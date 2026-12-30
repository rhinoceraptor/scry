//! Running one request on several hosts at once.
//!
//! Each host has its own connection and agent, so a host that fails or is
//! slow doesn't stop the others. What only one can use at a time is the
//! terminal. So the hosts are first checked together, with ssh told not to ask
//! anything, and those where it needed to are checked again one at a time.
//! Then sudo passwords are asked for one at a time, before any agent is
//! started, so no output arrives while a password is typed. The hosts that
//! need no password wait for this too.

use std::process::Output;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::thread;

use anyhow::{Result, anyhow};

use super::agent::{Agent, BlockedSignals, StopRequest, StopWatcher};
use super::ssh::Ssh;
use super::sudo::{self, Failure};
use super::{Connection, Options, bootstrap, preflight_result, run_preflight};
use crate::protocol::{Reply, Request};

/// How many hosts are checked at once. sshd starts refusing logins when more
/// than 10 are under way (`MaxStartups`), which a jump host shared by all of
/// them would reach.
const MAX_CONNECTING: usize = 8;

/// How many replies can wait to be printed. When it is full the agents'
/// connections back up, and they drop events and count them.
const EVENT_QUEUE: usize = 256;

/// One of the hosts to run on.
pub struct Host {
    pub options: Options,
    /// Put before each line the host's ssh or agent writes to stderr.
    pub label: String,
}

/// Something that happened on a host. `Ended` comes once for each host, and
/// last.
pub enum Event {
    /// It was checked and an agent is about to be started there.
    Connected {
        target: String,
        notices: Vec<String>,
    },
    Reply(Box<Reply>),
    Ended(Result<()>),
}

/// Runs `request` on every host, and passes on what happens with the host's
/// index in `hosts`. The first stop signal asks every agent to stop and send
/// its results, and a second exits.
pub fn call(
    hosts: &[Host],
    request: &Request,
    on_event: &mut dyn FnMut(usize, Event),
) -> Result<()> {
    let mut agents = Vec::new();
    for (index, connection) in connect(hosts)?.into_iter().enumerate() {
        let started = connection.and_then(|connection| {
            let label = hosts[index].label.clone();
            let agent = Agent::spawn(connection.command, Some(connection.bootstrap), label)?;
            Ok((agent, connection.target, connection.notices))
        });
        match started {
            Ok((agent, target, notices)) => {
                on_event(index, Event::Connected { target, notices });
                agents.push((index, agent));
            }
            Err(err) => on_event(index, Event::Ended(Err(err))),
        }
    }
    // Every command has been started, so none inherits the mask, and no
    // thread has been, so all of them do.
    let _signals = BlockedSignals::block()?;
    let agents = ask_for_passwords(agents, on_event);
    let watcher = StopWatcher::start("Stopping the remote runs...\n");
    thread::scope(|scope| {
        let (events, received) = mpsc::sync_channel(EVENT_QUEUE);
        for (index, agent, ready) in agents {
            let (events, stop) = (events.clone(), watcher.request());
            scope.spawn(move || {
                let emit = |event| {
                    // The receiver outlives every sender.
                    let _ = events.send((index, event));
                };
                let result = run(agent, ready, request, stop, &mut |reply| {
                    emit(Event::Reply(Box::new(reply)));
                });
                emit(Event::Ended(result));
            });
        }
        drop(events);
        for (index, event) in received {
            on_event(index, event);
        }
    });
    Ok(())
}

// Gets the agents whose sudo wants a password ready, one at a time. Returns
// the agents still to run, and whether each is ready. Ctrl-C at a prompt is
// for all the hosts, so it ends every one.
fn ask_for_passwords(
    agents: Vec<(usize, Agent)>,
    on_event: &mut dyn FnMut(usize, Event),
) -> Vec<(usize, Agent, bool)> {
    let mut started = Vec::new();
    let mut agents = agents.into_iter();
    while let Some((index, mut agent)) = agents.next() {
        if !agent.asks_for_password() {
            started.push((index, agent, false));
            continue;
        }
        let Err(err) = agent.wait_ready() else {
            started.push((index, agent, true));
            continue;
        };
        let cancelled = matches!(err.downcast_ref(), Some(Failure::Cancelled));
        on_event(index, Event::Ended(agent.close(Err(err))));
        if cancelled {
            let rest = started.drain(..).map(|(index, agent, _)| (index, agent));
            for (index, agent) in rest.chain(agents) {
                agent.abandon();
                on_event(index, Event::Ended(Err(Failure::Cancelled.into())));
            }
            return Vec::new();
        }
    }
    started
}

fn run(
    mut agent: Agent,
    ready: bool,
    request: &Request,
    stop: &StopRequest,
    on_reply: &mut dyn FnMut(Reply),
) -> Result<()> {
    let result = if ready { Ok(()) } else { agent.wait_ready() };
    let result = result.and_then(|()| agent.converse(request, stop, on_reply));
    agent.close(result)
}

// Checks every host, and prepares the commands that start the agents.
fn connect(hosts: &[Host]) -> Result<Vec<Result<Connection>>> {
    let binary = Arc::new(bootstrap::this_binary()?);
    let checked = in_parallel(hosts, |host| {
        let options = &host.options;
        let ssh = Ssh::new(options.host.as_deref(), options.ssh_command.as_deref())?;
        // Only plain ssh can be told not to ask, so a wrapper has to wait
        // for the terminal.
        let output = match ssh.without_questions() {
            Some(quiet) => Some(run_preflight(&quiet)?).filter(|o| !wanted_to_ask(o)),
            None => None,
        };
        Ok((ssh, output))
    });
    Ok(hosts
        .iter()
        .zip(checked)
        .map(|(host, checked)| {
            let (ssh, output) = checked?;
            let output = match output {
                Some(output) => output,
                None => run_preflight(&ssh)?,
            };
            // The agents start together, so ssh mustn't ask then either.
            // Usually it won't need to, since they share the connection that
            // the check opened.
            let ssh = ssh.without_questions().unwrap_or(ssh);
            preflight_result(&ssh, &output, host.options.force_temp_file, &binary)
        })
        .collect())
}

// Whether ssh failed for want of something it could have asked on the
// terminal, such as a password or whether to trust a new host key.
fn wanted_to_ask(output: &Output) -> bool {
    /// ssh's own exit status when it fails, rather than the remote command's.
    const SSH_FAILED: i32 = 255;
    let stderr = String::from_utf8_lossy(&output.stderr);
    output.status.code() == Some(SSH_FAILED)
        && sudo::can_ask()
        && ["Permission denied", "Host key verification failed"]
            .iter()
            .any(|text| stderr.contains(text))
}

// Calls `work` on each item, at most `MAX_CONNECTING` at a time, and gives the
// results in the items' order.
fn in_parallel<T: Sync, R: Send>(
    items: &[T],
    work: impl Fn(&T) -> Result<R> + Sync,
) -> Vec<Result<R>> {
    let next = AtomicUsize::new(0);
    let results: Vec<Mutex<Option<Result<R>>>> = items.iter().map(|_| Mutex::new(None)).collect();
    thread::scope(|scope| {
        for _ in 0..items.len().min(MAX_CONNECTING) {
            scope.spawn(|| {
                loop {
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    let Some(item) = items.get(index) else { break };
                    let result = work(item);
                    *results[index]
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner) = Some(result);
                }
            });
        }
    });
    results
        .into_iter()
        .map(|result| {
            result
                .into_inner()
                .unwrap_or_else(PoisonError::into_inner)
                .unwrap_or_else(|| Err(anyhow!("the host wasn't checked")))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::os::unix::process::ExitStatusExt;
    use std::process::ExitStatus;
    use std::time::Duration;

    use super::*;

    #[test]
    fn gives_results_in_order_whatever_finishes_first() {
        let items: Vec<u64> = (0..20).collect();
        let running = AtomicUsize::new(0);
        let results = in_parallel(&items, |&n| {
            let now = running.fetch_add(1, Ordering::SeqCst) + 1;
            assert!(now <= MAX_CONNECTING);
            thread::sleep(Duration::from_millis(20 - n));
            running.fetch_sub(1, Ordering::SeqCst);
            if n == 3 {
                Err(anyhow!("no {n}"))
            } else {
                Ok(n)
            }
        });
        for (n, result) in results.into_iter().enumerate() {
            match result {
                Ok(got) => assert_eq!(got, n as u64),
                Err(err) => assert_eq!((n, err.to_string().as_str()), (3, "no 3")),
            }
        }
    }

    #[test]
    fn asks_again_only_when_ssh_itself_failed() {
        let output = |code: i32, stderr: &str| Output {
            status: ExitStatus::from_raw(code << 8),
            stdout: Vec::new(),
            stderr: stderr.as_bytes().to_vec(),
        };
        let denied = "jack@web1: Permission denied (publickey,password).";
        assert_eq!(wanted_to_ask(&output(255, denied)), sudo::can_ask());
        assert!(!wanted_to_ask(&output(1, denied)));
        assert!(!wanted_to_ask(&output(255, "Connection timed out")));
    }
}
