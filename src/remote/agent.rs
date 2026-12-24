//! Both ends of the agent protocol.
//!
//! The agent sends a [`Hello`] first, so the local side can stop early if the
//! two binaries don't match. The local side answers with its own [`Hello`],
//! then the [`Request`]. The agent then sends [`Reply`]s until
//! [`Reply::Done`] or [`Reply::Failed`].

use std::io::{BufReader, BufWriter, Read, Write};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

use anyhow::{Context, Result, anyhow, bail, ensure};

use crate::output::escape_text;
use crate::protocol::wire::{read_frame, write_frame};
use crate::protocol::{Hello, Message, Reply, Request, StopReason, VERSION};
use crate::session;

/// Serves one request as the agent: reads it from `input`, runs it here, and
/// writes the replies to `output`.
pub fn serve(input: impl Read, output: impl Write) -> Result<()> {
    let mut input = BufReader::new(input);
    let mut output = BufWriter::new(output);
    write_frame(&mut output, &Hello { version: VERSION })?;
    output.flush()?;
    let hello: Hello =
        read_frame(&mut input)?.ok_or_else(|| anyhow!("the input closed before the hello"))?;
    ensure!(
        hello.version == VERSION,
        "the local side speaks protocol version {}, but this agent speaks {VERSION}",
        hello.version
    );
    let request: Request =
        read_frame(&mut input)?.ok_or_else(|| anyhow!("the input closed before the request"))?;

    // Keep running if a write fails, so the probes are detached and the run
    // ends the normal way.
    let mut write_error = None;
    session::execute(&request, &mut |reply| {
        if write_error.is_none()
            && let Err(err) = write_frame(&mut output, &reply).and_then(|()| output.flush())
        {
            write_error = Some(err);
        }
    });
    match write_error {
        Some(err) => Err(anyhow::Error::new(err).context("sending a reply failed")),
        None => Ok(()),
    }
}

/// Starts an agent with `command`, sends it `request`, and passes each reply
/// to `on_reply`. Text in the replies has its control characters escaped,
/// since the agent's host may not be trustworthy.
///
/// The agent runs in its own process group, so a Ctrl-C in this terminal
/// reaches only us.
pub fn call(
    mut command: Command,
    request: &Request,
    on_reply: &mut dyn FnMut(Reply),
) -> Result<()> {
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .process_group(0);
    let mut child = command.spawn().context("starting the agent failed")?;
    let mut stdin = child.stdin.take().expect("stdin is piped");
    let mut stdout = BufReader::new(child.stdout.take().expect("stdout is piped"));

    let mut converse = || -> Result<()> {
        let hello: Hello = read_frame(&mut stdout)?
            .ok_or_else(|| anyhow!("the agent exited before it started talking"))?;
        ensure!(
            hello.version == VERSION,
            "the agent speaks protocol version {}, but this binary speaks {VERSION}",
            hello.version
        );
        write_frame(&mut stdin, &Hello { version: VERSION })?;
        write_frame(&mut stdin, request)?;
        stdin.flush()?;
        loop {
            let Some(mut reply) = read_frame::<Reply>(&mut stdout)? else {
                bail!("the agent exited before it finished");
            };
            clean(&mut reply);
            let last = matches!(reply, Reply::Done | Reply::Failed { .. });
            on_reply(reply);
            if last {
                return Ok(());
            }
        }
    };
    let result = converse();
    // Closing its stdin tells the agent we're gone.
    drop(stdin);
    let status = child.wait().context("waiting for the agent failed")?;
    result.with_context(|| format!("the agent failed ({status})"))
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
        Reply::Plan(plan) => {
            plan.probes.iter_mut().for_each(text);
            names(&mut plan.maps);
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
            limits: Limits {
                duration: None,
                map_entries: 16,
                max_map_memory: 64 << 20,
                max_events: 10,
            },
        }
    }

    // Runs `serve` on an in-memory conversation and returns its replies.
    fn serve_replies(request: &Request) -> Vec<Reply> {
        let mut input = Vec::new();
        write_frame(&mut input, &Hello { version: VERSION }).unwrap();
        write_frame(&mut input, request).unwrap();
        let mut output = Vec::new();
        serve(input.as_slice(), &mut output).unwrap();
        let mut output = output.as_slice();
        assert_eq!(
            read_frame::<Hello>(&mut output).unwrap(),
            Some(Hello { version: VERSION })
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
    fn refuses_another_protocol_version() {
        let mut input = Vec::new();
        write_frame(
            &mut input,
            &Hello {
                version: VERSION + 1,
            },
        )
        .unwrap();
        let err = serve(input.as_slice(), Vec::new()).unwrap_err();
        assert!(err.to_string().contains("protocol version"), "{err}");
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
