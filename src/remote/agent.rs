//! Both ends of the agent protocol.
//!
//! The agent sends a [`Hello`] first, so the local side can stop early if the
//! two binaries don't match. The local side answers with its own [`Hello`],
//! then the [`Request`]. The agent then sends [`Reply`]s until
//! [`Reply::Done`] or [`Reply::Failed`].
//!
//! While the request runs, the local side can send [`Control::Stop`], which
//! stops the run as Ctrl-C would. If its stream ends instead, the local side
//! is gone (killed, or the connection dropped), and the agent stops the run
//! at once, so the probes are detached. Both reach the runtime as signals
//! to the thread running the request, which waits for them anyway.
//!
//! A connection can also go quiet without closing, when a laptop sleeps or
//! a network drops packets, and sshd may never notice. So the local side
//! sends [`Control::Ping`] every [`PING_INTERVAL`], and the agent stops the
//! run if it hears nothing for [`LINK_TIMEOUT`]. If it is still running
//! `LINK_GRACE` after that, stuck sending results nobody receives, it
//! exits, which detaches everything just as `kill -9` would.

use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail, ensure};

use crate::output::escape_text;
use crate::protocol::wire::{read_frame, write_frame};
use crate::protocol::{
    Control, Hello, LINK_TIMEOUT, Message, PING_INTERVAL, Reply, Request, StopReason, VERSION,
};
use crate::runtime::signals::{StopSignals, Thread};
use crate::session;

use super::Bootstrap;
use super::sudo::{self, Answerer};

/// Sets the agent up before it serves: names the process `scry`, so it is
/// recognizable however it was started (a memfd runs with a number for a
/// name), and deletes `remove`, the temp file it was started from, if any.
pub fn start(remove: Option<&Path>) -> Result<()> {
    // SAFETY: PR_SET_NAME reads a NUL-terminated string of at most 16 bytes.
    unsafe { libc::prctl(libc::PR_SET_NAME, c"scry".as_ptr()) };
    let Some(path) = remove else {
        return Ok(());
    };
    // Only ever delete our own binary, in the private directory made for it.
    let exe = std::fs::read_link("/proc/self/exe").context("reading /proc/self/exe failed")?;
    ensure!(
        exe == path,
        "won't remove {}, which isn't this binary ({})",
        path.display(),
        exe.display()
    );
    std::fs::remove_file(path).with_context(|| format!("removing {} failed", path.display()))?;
    if let Some(dir) = path.parent() {
        std::fs::remove_dir(dir).with_context(|| format!("removing {} failed", dir.display()))?;
    }
    Ok(())
}

/// Serves one request as the agent: reads it from `input`, runs it here, and
/// writes the replies to `output`.
pub fn serve(input: impl Read + Send + 'static, output: impl Write + Send) -> Result<()> {
    // Keep the stop signals blocked throughout, so one that arrives outside
    // the runtime's wait is held for it rather than killing us halfway.
    let signals = StopSignals::block().context("blocking signals failed")?;
    let result = serve_blocked(input, output, &signals);
    // Swallow any signal still pending, so it doesn't fire once the mask is
    // restored. (The watcher no longer sends any by now.)
    while let Ok(Some(_)) = signals.wait(Duration::ZERO) {}
    result
}

fn serve_blocked(
    input: impl Read + Send + 'static,
    output: impl Write + Send,
    _signals: &StopSignals,
) -> Result<()> {
    let link = Arc::new(Link::new(Thread::current()));
    {
        let link = Arc::clone(&link);
        thread::spawn(move || {
            monitor(&link, LINK_TIMEOUT, LINK_GRACE, || {
                // SAFETY: exits at once, without running anything else.
                unsafe { libc::_exit(1) }
            })
        });
    }
    let mut input = BufReader::new(input);
    let mut output = BufWriter::new(output);
    write_frame(&mut output, &Hello::ours())?;
    output.flush()?;
    let hello: Hello =
        read_frame(&mut input)?.ok_or_else(|| anyhow!("the input closed before the hello"))?;
    link.heard();
    ensure!(
        hello.version == VERSION,
        "the local side is scry {}, but this agent is scry {VERSION}",
        escape_text(&hello.version)
    );
    let request: Request =
        read_frame(&mut input)?.ok_or_else(|| anyhow!("the input closed before the request"))?;
    link.heard();
    watch(input, Arc::clone(&link));
    if request.command.is_some() {
        // The local side refuses this too; a command would run as root on
        // the traced host.
        write_frame(
            &mut output,
            &Reply::Failed {
                code: "command-on-host".to_string(),
                message: "`-c` only runs commands on this machine, not on a traced host"
                    .to_string(),
                diagnosed: false,
            },
        )?;
        output.flush()?;
        return Ok(());
    }

    // Replies go through a bounded queue to a writer thread, so a slow
    // connection can't hold up the run: when the queue is full, printf
    // and similar events are dropped and counted. Everything else waits for room.
    let (queue, replies) = mpsc::sync_channel::<Reply>(REPLY_QUEUE);
    let written = thread::scope(|scope| {
        let writer = scope.spawn(move || write_replies(replies, output));
        let mut dropped = 0;
        session::execute(&request, &mut |mut reply| {
            match &mut reply {
                Reply::Message(Message::Printf { .. } | Message::Report { .. }) => {
                    if let Err(mpsc::TrySendError::Full(_)) = queue.try_send(reply) {
                        dropped += 1;
                    }
                    return;
                }
                Reply::Message(Message::Finished {
                    dropped_events,
                    reason,
                    ..
                }) => {
                    *dropped_events = dropped;
                    if link.is_lost() {
                        *reason = StopReason::Disconnected;
                    }
                }
                _ => {}
            }
            // An error means the writer has stopped, and it reports why. The
            // run goes on, so the probes are detached the normal way. (The
            // watcher also notices that the local side is gone.)
            let _ = queue.send(reply);
        });
        drop(queue);
        writer.join().expect("the writer doesn't panic")
    });
    link.finish();
    written.context("sending a reply failed")
}

/// How many replies can wait for a slow connection before printf events are
/// dropped.
const REPLY_QUEUE: usize = 1024;

// Writes replies until the queue closes, flushing whenever it runs empty.
fn write_replies(replies: mpsc::Receiver<Reply>, mut output: impl Write) -> std::io::Result<()> {
    loop {
        let reply = match replies.try_recv() {
            Ok(reply) => reply,
            Err(mpsc::TryRecvError::Empty) => {
                output.flush()?;
                match replies.recv() {
                    Ok(reply) => reply,
                    Err(mpsc::RecvError) => return Ok(()),
                }
            }
            Err(mpsc::TryRecvError::Disconnected) => return output.flush(),
        };
        write_frame(&mut output, &reply)?;
    }
}

/// How long an agent that lost its link may keep running, sending its
/// results in case the link comes back, before it exits.
const LINK_GRACE: Duration = Duration::from_secs(10);

// What the agent knows about the local side: when it was last heard from,
// and the thread to signal when it asks to stop (SIGINT) or is gone
// (SIGHUP). Once finished, no more signals are sent: the flag is checked
// and the signal sent under its lock, so after setting it the caller can
// clear any that are pending.
struct Link {
    runner: Thread,
    finished: Mutex<bool>,
    heard: Mutex<Instant>,
    // Set before the run is stopped for losing the local side.
    lost: AtomicBool,
}

impl Link {
    fn new(runner: Thread) -> Link {
        Link {
            runner,
            finished: Mutex::new(false),
            heard: Mutex::new(Instant::now()),
            lost: AtomicBool::new(false),
        }
    }

    // Stops the run because the local side is gone.
    fn lose(&self) {
        self.lost.store(true, Ordering::SeqCst);
        self.signal(libc::SIGHUP);
    }

    fn is_lost(&self) -> bool {
        self.lost.load(Ordering::SeqCst)
    }

    fn heard(&self) {
        *self.heard.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
    }

    fn quiet_for(&self) -> Duration {
        self.heard
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .elapsed()
    }

    fn signal(&self, signal: libc::c_int) {
        let finished = self.finished.lock().unwrap_or_else(|e| e.into_inner());
        if !*finished {
            let _ = self.runner.signal(signal);
        }
    }

    fn finish(&self) {
        *self.finished.lock().unwrap_or_else(|e| e.into_inner()) = true;
    }

    fn is_finished(&self) -> bool {
        *self.finished.lock().unwrap_or_else(|e| e.into_inner())
    }
}

// Reads the rest of `input` on another thread, noting each frame on `link`
// and passing on requests to stop.
fn watch(mut input: impl Read + Send + 'static, link: Arc<Link>) {
    thread::spawn(move || {
        // Signal masks are inherited, so the stop signals are blocked here
        // too, and a stray one can't be taken by this thread instead.
        loop {
            match read_frame::<Control>(&mut input) {
                Ok(Some(control)) => {
                    link.heard();
                    if control == Control::Stop {
                        link.signal(libc::SIGINT);
                    }
                }
                // The stream ended or broke: the local side is gone.
                Ok(None) | Err(_) => break link.lose(),
            }
        }
    });
}

// Stops the run when nothing has been heard for `timeout`, and calls
// `give_up` if it still hasn't finished `grace` later. Returns once the run
// has finished.
fn monitor(link: &Link, timeout: Duration, grace: Duration, give_up: impl FnOnce()) {
    let tick = (timeout / 10).min(Duration::from_secs(1));
    while !link.is_finished() {
        thread::sleep(tick);
        if link.quiet_for() < timeout {
            continue;
        }
        notice(
            format!(
                "scry agent: nothing heard from the local side for {}s, so stopping\n",
                timeout.as_secs()
            )
            .as_bytes(),
        );
        link.lose();
        let deadline = Instant::now() + grace;
        while Instant::now() < deadline {
            if link.is_finished() {
                return;
            }
            thread::sleep(tick);
        }
        return give_up();
    }
}

/// Starts an agent with `command` and sends it `request`, and passes each
/// reply to `on_reply`. With `bootstrap`, the command is a bootstrap: once
/// it is ready, answering sudo's password prompt meanwhile if asked to, it
/// is sent the binary first.
///
/// The first Ctrl-C (or SIGTERM or SIGHUP) asks the agent to stop and send
/// its results; a second one exits without waiting.
pub fn call(
    command: Command,
    bootstrap: Option<Bootstrap>,
    request: &Request,
    on_reply: &mut dyn FnMut(Reply),
) -> Result<()> {
    let mut agent = Agent::spawn(command, bootstrap, String::new())?;
    let signals = BlockedSignals::block()?;
    let result = agent.wait_ready().and_then(|()| {
        let watcher = StopWatcher::start("Stopping the remote run...\n");
        agent.converse(request, watcher.request(), on_reply)
    });
    let result = agent.close(result);
    drop(signals);
    result
}

/// The local side of one agent, from starting its command to its end:
/// [`spawn`](Agent::spawn), [`wait_ready`](Agent::wait_ready),
/// [`converse`](Agent::converse), then always [`close`](Agent::close).
///
/// The agent's command runs in its own process group, so a Ctrl-C in this
/// terminal reaches only us.
pub struct Agent {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    bootstrap: Option<Bootstrap>,
    /// Put before each line of its stderr.
    label: String,
}

impl Agent {
    /// Starts `command`. Call this before blocking signals, since the mask is
    /// inherited across exec. Block them before the other steps, which start
    /// threads: threads inherit the mask too, and one without them blocked
    /// would take them.
    pub fn spawn(
        mut command: Command,
        bootstrap: Option<Bootstrap>,
        label: String,
    ) -> Result<Agent> {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()
            .context("starting the agent failed")?;
        Ok(Agent {
            stdin: child.stdin.take(),
            stdout: BufReader::new(child.stdout.take().expect("stdout is piped")),
            child,
            bootstrap,
            label,
        })
    }

    /// Whether getting ready may ask for a password on the terminal.
    pub fn asks_for_password(&self) -> bool {
        self.bootstrap.as_ref().is_some_and(|b| b.sudo_password)
    }

    /// Starts passing on its stderr, and waits until its bootstrap, if it has
    /// one, can take the binary. Asks for sudo's password if it wants one.
    pub fn wait_ready(&mut self) -> Result<()> {
        let stderr = self.child.stderr.take().expect("this is called once");
        let label = self.label.clone();
        let Some(bootstrap) = &self.bootstrap else {
            relay_stderr(stderr, None, label);
            return Ok(());
        };
        if !bootstrap.sudo_password {
            relay_stderr(stderr, None, label);
            return super::bootstrap::wait_ready(&mut self.stdout);
        }
        let input = self.stdin.as_ref().expect("stdin is piped");
        let (answerer, handle) = sudo::answerer(input, self.child.id(), &bootstrap.target)
            .context("preparing to answer sudo failed")?;
        relay_stderr(stderr, Some(answerer), label);
        let ready = super::bootstrap::wait_ready(&mut self.stdout);
        // This also closes the answerer's copy of stdin, which must happen
        // for the agent to see the end of its input.
        handle.finish();
        match handle.failure() {
            Some(failure) => Err(failure.into()),
            None => ready,
        }
    }

    /// Sends the binary, if there is a bootstrap to take it, and `request`,
    /// and passes on the replies until the last. Asks the agent to stop once
    /// `stop` is set. Text in the replies has its control characters escaped,
    /// since the agent's host may not be trustworthy.
    pub fn converse(
        &mut self,
        request: &Request,
        stop: &StopRequest,
        on_reply: &mut dyn FnMut(Reply),
    ) -> Result<()> {
        let mut input = self.stdin.take().expect("this is called once");
        if let Some(bootstrap) = &self.bootstrap {
            // The agent doesn't talk until it has started, so if this
            // fails, reading its hello reports why.
            let _ = input
                .write_all(&bootstrap.binary)
                .and_then(|()| input.flush());
        }
        let hello: Hello = read_frame(&mut self.stdout)?
            .ok_or_else(|| anyhow!("the agent exited before it started talking"))?;
        ensure!(
            hello.version == VERSION,
            "the agent is scry {}, but this is scry {VERSION}",
            escape_text(&hello.version)
        );
        write_frame(&mut input, &Hello::ours())?;
        write_frame(&mut input, request)?;
        input.flush()?;
        // From here this owns the agent's stdin. Dropping it closes that,
        // which tells the agent we're gone, if it is still running.
        let _keeper = LinkKeeper::start(input, stop.clone());
        loop {
            let Some(mut reply) = read_frame::<Reply>(&mut self.stdout)? else {
                bail!("the agent exited before it finished");
            };
            clean(&mut reply);
            let last = matches!(reply, Reply::Done | Reply::Failed { .. });
            on_reply(reply);
            if last {
                return Ok(());
            }
        }
    }

    /// Closes the agent's input, if it is still open, and waits for its
    /// command to end. Adds how that ended to an error in `result`.
    pub fn close(mut self, result: Result<()>) -> Result<()> {
        drop(self.stdin.take());
        let status = self.child.wait().context("waiting for the agent failed")?;
        result.with_context(|| format!("the agent failed ({status})"))
    }

    /// Ends the agent's command without starting the agent.
    pub fn abandon(mut self) {
        // SAFETY: kill takes no pointers. The group was made for the child,
        // which hasn't been waited for, so its ID is still in use.
        unsafe { libc::kill(-(self.child.id() as i32), libc::SIGTERM) };
        drop(self.stdin.take());
        let _ = self.child.wait();
    }
}

/// Keeps the stop signals blocked on this thread, and discards any still
/// pending when dropped, so none fires once the mask is restored.
pub struct BlockedSignals(StopSignals);

impl BlockedSignals {
    pub fn block() -> Result<BlockedSignals> {
        let signals = StopSignals::block().context("blocking signals failed")?;
        Ok(BlockedSignals(signals))
    }
}

impl Drop for BlockedSignals {
    fn drop(&mut self) {
        while let Ok(Some(_)) = self.0.wait(Duration::ZERO) {}
    }
}

/// Whether the user has asked for the run to stop.
#[derive(Clone, Default)]
pub struct StopRequest(Arc<AtomicBool>);

impl StopRequest {
    fn set(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn is_set(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// How often the threads below look at their flags.
const TICK: Duration = Duration::from_millis(100);

/// Waits for stop signals on its own thread, for every agent of a run. The
/// first sets the [`StopRequest`]. The second exits: the agents stop when
/// their input closes.
pub struct StopWatcher {
    request: StopRequest,
    done: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl StopWatcher {
    /// The stop signals must be blocked on the calling thread. `stopping` is
    /// printed on the first signal.
    pub fn start(stopping: &'static str) -> StopWatcher {
        let request = StopRequest::default();
        let done = Arc::new(AtomicBool::new(false));
        let (requested, flag) = (request.clone(), Arc::clone(&done));
        let thread = thread::spawn(move || {
            // The mask is inherited from the spawning thread, so this only
            // gets a handle to wait with.
            let Ok(signals) = StopSignals::block() else {
                return;
            };
            while !flag.load(Ordering::SeqCst) {
                match signals.wait(TICK) {
                    Ok(Some(signal)) if !requested.is_set() => {
                        crate::runtime::signals::end_echoed_line(signal);
                        notice(stopping.as_bytes());
                        requested.set();
                    }
                    Ok(Some(signal)) => std::process::exit(128 + signal),
                    Ok(None) => {}
                    Err(_) => return,
                }
            }
        });
        StopWatcher {
            request,
            done,
            thread: Some(thread),
        }
    }

    pub fn request(&self) -> &StopRequest {
        &self.request
    }
}

impl Drop for StopWatcher {
    fn drop(&mut self) {
        self.done.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

// Pings an agent on its own thread while it runs, and passes on a request to
// stop. Dropping it closes the agent's stdin.
struct LinkKeeper {
    done: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl LinkKeeper {
    fn start(mut agent: impl Write + Send + 'static, stop: StopRequest) -> LinkKeeper {
        let done = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&done);
        let thread = thread::spawn(move || {
            // Errors are left to the thread reading the replies, which sees
            // the agent's output end.
            let mut send = |control| write_frame(&mut agent, &control).and_then(|()| agent.flush());
            let mut asked = false;
            let mut pinged = Instant::now();
            while !flag.load(Ordering::SeqCst) {
                if pinged.elapsed() >= PING_INTERVAL {
                    pinged = Instant::now();
                    let _ = send(Control::Ping);
                }
                if !asked && stop.is_set() {
                    asked = true;
                    let _ = send(Control::Stop);
                }
                thread::sleep(TICK);
            }
        });
        LinkKeeper {
            done,
            thread: Some(thread),
        }
    }
}

impl Drop for LinkKeeper {
    fn drop(&mut self) {
        self.done.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

// Copies the agent's stderr (and ssh's) to ours a line at a time, with
// control characters escaped: the host may not be trustworthy. With an
// answerer, it also answers sudo's password prompt, which ends no line.
// `label` goes before each line.
fn relay_stderr(
    stderr: impl Read + AsRawFd + Send + 'static,
    mut answerer: Option<Answerer>,
    label: String,
) {
    thread::spawn(move || {
        let fd = stderr.as_raw_fd();
        let mut lines = BufReader::new(stderr);
        let mut partial = Vec::new();
        loop {
            let answering = answerer.as_ref().is_some_and(Answerer::active);
            let waiting = answering && !partial.is_empty() && lines.buffer().is_empty();
            if waiting && !readable(fd, sudo::QUESTION_WAIT) {
                if answerer.as_mut().is_some_and(|a| a.look(&partial, true)) {
                    partial.clear();
                }
                continue;
            }
            let Ok(buffer) = lines.fill_buf() else { break };
            if buffer.is_empty() {
                break;
            }
            let (taken, ended) = match buffer.iter().position(|&b| b == b'\n') {
                Some(at) => (at + 1, true),
                None => (buffer.len(), false),
            };
            partial.extend_from_slice(&buffer[..taken]);
            lines.consume(taken);
            if ended && answerer.as_mut().is_some_and(|a| a.drop_line(&partial)) {
                partial.clear();
            } else if ended {
                let text = String::from_utf8_lossy(&partial);
                let text = escape_text(text.trim_end_matches('\n')).replace('\n', "\\n");
                notice(format!("{label}{text}\n").as_bytes());
                partial.clear();
            } else if answerer.as_mut().is_some_and(|a| a.look(&partial, false)) {
                partial.clear();
            }
        }
        if !partial.is_empty() {
            let text = escape_text(&String::from_utf8_lossy(&partial));
            notice(format!("{label}{text}\n").as_bytes());
        }
    });
}

// Whether `fd` has something to read within `timeout`.
fn readable(fd: i32, timeout: Duration) -> bool {
    let mut poll = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let millis = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
    // SAFETY: one pollfd, which outlives the call.
    unsafe { libc::poll(&mut poll, 1, millis) != 0 }
}

// Writes to stderr without taking its lock, which the main thread holds
// while it prints. Best effort: a short or failed write loses only this.
fn notice(text: &[u8]) {
    // SAFETY: the pointer and length describe `text`, and fd 2 is only
    // written to, never closed.
    let _ = unsafe { libc::write(libc::STDERR_FILENO, text.as_ptr().cast(), text.len()) };
}

// Escapes control characters in the text of a reply from another host.
// Traced values are escaped when they are printed, so only the text that is
// printed as it is needs this.
fn clean(reply: &mut Reply) {
    let text = |s: &mut String| *s = escape_text(s);
    let names = |maps: &mut Vec<crate::protocol::MapMeta>| {
        for map in maps {
            text(&mut map.name);
            map.key_types.iter_mut().for_each(text);
            text(&mut map.value);
        }
    };
    match reply {
        Reply::Diagnostic(diagnostic) => {
            text(&mut diagnostic.message);
            diagnostic.notes.iter_mut().for_each(text);
        }
        Reply::Probes(probes) => {
            for probe in probes {
                text(&mut probe.name);
                for arg in probe.args.iter_mut().flatten() {
                    text(&mut arg.name);
                    text(&mut arg.c_type);
                    text(&mut arg.ty);
                }
            }
        }
        Reply::Doctor(checks) => {
            for check in checks {
                text(&mut check.name);
                text(&mut check.detail);
            }
        }
        Reply::Plan(plan) => {
            plan.params.iter_mut().for_each(text);
            plan.probes.iter_mut().for_each(text);
            names(&mut plan.maps);
            for pair in &mut plan.pairs {
                text(&mut pair.name);
                pair.key_types.iter_mut().for_each(text);
                pair.keeps.iter_mut().for_each(text);
                pair.start.iter_mut().chain(&mut pair.end).for_each(text);
            }
            text(&mut plan.target.hostname);
            text(&mut plan.target.kernel);
            text(&mut plan.target.arch);
            text(&mut plan.hash);
        }
        Reply::Message(Message::Started {
            probes,
            maps,
            formats,
            ..
        }) => {
            probes.iter_mut().for_each(text);
            names(maps);
            formats.iter_mut().for_each(text);
        }
        Reply::Message(Message::Map(snapshot)) => text(&mut snapshot.name),
        Reply::Message(Message::Pair(stats)) => text(&mut stats.name),
        Reply::Message(Message::Finished {
            reason: StopReason::Signal { name },
            ..
        }) => text(name),
        Reply::Message(_) => {}
        Reply::Failed { code, message, .. } => {
            text(code);
            text(message);
        }
        Reply::Done => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::wire::read_frame;
    use crate::protocol::{Action, Limits};
    use crate::syntax::diagnostic::{Code, Diagnostic};
    use crate::syntax::span::Span;

    fn request(action: Action, script: &str) -> Request {
        Request {
            action,
            source_name: "-e".to_string(),
            script: script.to_string(),
            imports: Vec::new(),
            params: Vec::new(),
            pid: None,
            command: None,
            limits: Limits {
                duration: None,
                map_entries: 16,
                max_map_memory: 64 << 20,
                max_events: 10,
                max_probes: 100,
            },
            include_self: false,
            build_ids: false,
            approved: None,
        }
    }

    // Runs `serve` on an in-memory conversation and returns its replies.
    fn serve_replies(request: &Request) -> Vec<Reply> {
        let mut input = Vec::new();
        write_frame(&mut input, &Hello::ours()).unwrap();
        write_frame(&mut input, request).unwrap();
        let mut output = Vec::new();
        serve(std::io::Cursor::new(input), &mut output).unwrap();
        let mut output = output.as_slice();
        assert_eq!(
            read_frame::<Hello>(&mut output).unwrap(),
            Some(Hello::ours())
        );
        std::iter::from_fn(|| read_frame::<Reply>(&mut output).unwrap()).collect()
    }

    #[test]
    fn serves_a_check() {
        // `check` counts CPUs, and the nix build sandbox has no /sys.
        if !std::path::Path::new("/sys/devices/system/cpu/possible").exists() {
            return;
        }
        let replies = serve_replies(&request(Action::Check, "BEGIN { printf(\"hi\\n\"); }"));
        let [Reply::Plan(plan), Reply::Done] = replies.as_slice() else {
            panic!("{replies:?}")
        };
        assert!(plan.probes.is_empty());
    }

    #[test]
    fn serves_script_errors_as_diagnostics() {
        let replies = serve_replies(&request(Action::Run, "BEGIN { printf(\"%d\"); }"));
        let [
            Reply::Diagnostic(diagnostic),
            Reply::Failed {
                code,
                diagnosed: true,
                ..
            },
        ] = replies.as_slice()
        else {
            panic!("{replies:?}")
        };
        assert_eq!(diagnostic.code.as_str(), code);
    }

    #[test]
    fn refuses_another_version() {
        let mut input = Vec::new();
        write_frame(
            &mut input,
            &Hello {
                version: format!("{VERSION}-other"),
            },
        )
        .unwrap();
        let err = serve(std::io::Cursor::new(input), Vec::new()).unwrap_err();
        assert!(
            err.to_string().contains("-other, but this agent is scry"),
            "{err}"
        );
    }

    #[test]
    fn stops_when_the_local_side_goes_quiet() {
        use crate::runtime::signals::StopSignals;

        // A stand-in for the run: waits for a stop signal, then either
        // finishes or, to test the grace period, hangs.
        let run = |finish: bool| {
            let (tx, rx) = mpsc::channel();
            let runner = thread::spawn(move || {
                let signals = StopSignals::block().unwrap();
                tx.send(Thread::current()).unwrap();
                let signal = signals.wait(Duration::from_secs(5)).unwrap();
                (signal, finish)
            });
            (Arc::new(Link::new(rx.recv().unwrap())), runner)
        };

        // Heard from in time: nothing happens until the run finishes.
        let (link, runner) = run(true);
        let pinger = {
            let link = Arc::clone(&link);
            thread::spawn(move || {
                for _ in 0..6 {
                    thread::sleep(Duration::from_millis(50));
                    link.heard();
                }
                link.signal(libc::SIGINT);
                link.finish();
            })
        };
        monitor(
            &link,
            Duration::from_millis(200),
            Duration::from_millis(200),
            || panic!("gave up on a live link"),
        );
        pinger.join().unwrap();
        assert_eq!(runner.join().unwrap().0, Some(libc::SIGINT));

        // Quiet: the run is stopped with SIGHUP, and finishing in time
        // means no giving up.
        let (link, runner) = run(true);
        let finisher = {
            let link = Arc::clone(&link);
            thread::spawn(move || {
                let result = runner.join().unwrap();
                link.finish();
                result
            })
        };
        monitor(
            &link,
            Duration::from_millis(100),
            Duration::from_secs(2),
            || panic!("gave up on a run that finished"),
        );
        assert_eq!(finisher.join().unwrap().0, Some(libc::SIGHUP));

        // Quiet, and the run never finishes: give up after the grace.
        let (link, runner) = run(false);
        let started = Instant::now();
        let mut gave_up = false;
        monitor(
            &link,
            Duration::from_millis(100),
            Duration::from_millis(200),
            || gave_up = true,
        );
        assert!(gave_up);
        assert!(started.elapsed() >= Duration::from_millis(300));
        assert_eq!(runner.join().unwrap().0, Some(libc::SIGHUP));
    }

    #[test]
    fn cleans_text_from_the_agent() {
        let mut reply = Reply::Diagnostic(
            Diagnostic::new(Code::UnknownName, Span::new(0, 0), "bad \x1b[2J name")
                .with_note("line one\nline two"),
        );
        clean(&mut reply);
        let Reply::Diagnostic(diagnostic) = reply else {
            unreachable!()
        };
        assert_eq!(diagnostic.message, "bad \\x1b[2J name");
        assert_eq!(diagnostic.notes, ["line one\nline two"]);
    }
}
