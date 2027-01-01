//! Turns protocol messages and diagnostics into text for people or JSON for
//! programs.
//!
//! All traced data is untrusted: a process can choose any name for itself,
//! including terminal escape codes or text aimed at whoever reads the output.
//! Text output escapes such characters. In JSON output, traced values have
//! fields of their own, with JSON's own escaping.

use std::collections::{HashMap, HashSet};
use std::io::{self, Write};
use std::time::Duration;

use serde_json::{Value as Json, json};

use crate::format;
use crate::format::format_bytes;
use crate::protocol::{
    Aggregate, Bucket, CheckStatus, DoctorCheck, Limits, MapEntry, MapMeta, MapSnapshot, Message,
    PairMeta, Plan, Point, ProbeInfo, StopReason, Value,
};
use crate::syntax::diagnostic::{Diagnostic, Severity};
use crate::syntax::span::Source;

mod folded;
pub mod hosts;

/// The version of the JSON output, which is included in every line. Change it
/// whenever a consumer of the old format would misread the new one.
pub const SCHEMA: u32 = 1;

/// Text output prints at most this many entries per map, choosing the ones
/// with the largest counts.
pub const MAX_PRINTED_ENTRIES: usize = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Results as text on `out`. Status and errors go to `status`.
    Human,
    /// One JSON object per line, with everything on `out`.
    Json,
    /// Maps of counts and sums as folded stacks on `out`, for flame graphs.
    /// Everything else is as in `Human`, but goes to `status`.
    Folded,
}

pub struct Output<'a> {
    format: Format,
    out: &'a mut dyn Write,
    status: &'a mut dyn Write,
    // The formats from `Message::Started`, used to format `printf` events.
    formats: Vec<Option<format::Format>>,
    max_events: u64,
    // The maps whose sizes are declared in the script.
    declared: HashSet<String>,
    // The `Message::Warning`s received, which are repeated after the results
    // that they affect.
    warnings: Vec<String>,
    // Whether folded lines start with the name of the map, because several
    // maps print them.
    folded_roots: bool,
    // The host that the output is from, if the run has several.
    host: Option<String>,
}

impl<'a> Output<'a> {
    pub fn new(format: Format, out: &'a mut dyn Write, status: &'a mut dyn Write) -> Output<'a> {
        Output {
            format,
            out,
            status,
            formats: Vec::new(),
            max_events: 0,
            declared: HashSet::new(),
            warnings: Vec::new(),
            folded_roots: false,
            host: None,
        }
    }

    /// Marks the output as coming from one of several hosts. JSON lines get a
    /// `host` field, and folded lines start with the host. For text, use
    /// [`hosts::HostWriter`].
    pub fn for_host(self, host: &str) -> Output<'a> {
        Output {
            host: Some(host.to_string()),
            ..self
        }
    }

    /// Finishes the output by writing anything that was held back.
    pub fn finish(&mut self) -> io::Result<()> {
        self.out.flush()?;
        self.status.flush()
    }

    pub fn message(&mut self, message: &Message) -> io::Result<()> {
        if let Message::Started {
            formats,
            limits,
            maps,
            ..
        } = message
        {
            self.folded_roots = maps.iter().filter(|m| folded::foldable(m)).count() > 1;
            // The runtime only sends formats that passed the type checker,
            // but a remote peer could send anything.
            self.formats = formats.iter().map(|f| format::parse(f).ok()).collect();
            self.max_events = limits.max_events;
            let declared = maps.iter().filter(|m| m.declared);
            self.declared = declared.map(|m| m.name.clone()).collect();
        }
        match self.format {
            Format::Human => self.human_message(message),
            Format::Json => {
                let json = self.json_message(message);
                self.json_line(json)
            }
            Format::Folded => self.folded_message(message),
        }
    }

    // Formats a `printf` event, or returns `None` if its format is unknown.
    fn render_printf(&self, format: u32, args: &[Value]) -> Option<String> {
        let format = self.formats.get(format as usize)?.as_ref()?;
        Some(format.render(args))
    }

    /// Reports an error or warning about the script.
    pub fn diagnostic(&mut self, source: &Source, diagnostic: &Diagnostic) -> io::Result<()> {
        match self.format {
            Format::Human | Format::Folded => {
                self.status.write_all(diagnostic.render(source).as_bytes())
            }
            Format::Json => {
                let (line, column) = source.line_col(diagnostic.span);
                self.json_line(json!({
                    "type": diagnostic.severity.as_str(),
                    "code": diagnostic.code.as_str(),
                    "message": diagnostic.message,
                    "source": source.file_name(diagnostic.span),
                    "line": line,
                    "column": column,
                    "notes": diagnostic.notes,
                }))
            }
        }
    }

    /// Reports an error that isn't about a place in the script. `code` must be
    /// stable, like the code of a diagnostic.
    pub fn error(&mut self, code: &str, message: &str) -> io::Result<()> {
        match self.format {
            Format::Human | Format::Folded => writeln!(self.status, "error: {message}"),
            Format::Json => self.json_line(json!({
                "type": "error",
                "code": code,
                "message": message,
            })),
        }
    }

    /// Tells the user something that doesn't stop the run, such as how the
    /// agent was delivered.
    pub fn notice(&mut self, message: &str) -> io::Result<()> {
        match self.format {
            Format::Human | Format::Folded => writeln!(self.status, "notice: {message}"),
            Format::Json => self.json_line(json!({
                "type": "notice",
                "message": message,
            })),
        }
    }

    /// Lists the probes found by `scry probes`. Names go to `out`, one per
    /// line, with each argument indented below if arguments were requested.
    pub fn probes(&mut self, probes: &[ProbeInfo]) -> io::Result<()> {
        if self.format == Format::Json {
            for probe in probes {
                self.json_line(json!({
                    "type": "probe",
                    "name": probe.name,
                    "args": probe.args.as_ref().map(|args| {
                        args.iter()
                            .map(|a| json!({ "name": a.name, "c_type": a.c_type, "type": a.ty }))
                            .collect::<Vec<_>>()
                    }),
                    "retval": probe.retval.as_ref().map(|a| json!({ "c_type": a.c_type, "type": a.ty })),
                }))?;
            }
            return Ok(());
        }
        if probes.is_empty() {
            return writeln!(self.status, "No probes match.");
        }
        for probe in probes {
            writeln!(self.out, "{}", probe.name)?;
            for arg in probe.args.iter().flatten() {
                writeln!(
                    self.out,
                    "    args.{}: {} ({})",
                    arg.name, arg.ty, arg.c_type
                )?;
            }
            if let Some(retval) = &probe.retval {
                writeln!(self.out, "    retval: {} ({})", retval.ty, retval.c_type)?;
            }
        }
        if probes.len() == crate::probes::MAX_PROBES {
            writeln!(
                self.status,
                "Showing the first {} probes; narrow the pattern to see the rest.",
                probes.len()
            )?;
        }
        Ok(())
    }

    /// Reports what `doctor` found, one check per line, then a summary.
    pub fn doctor(&mut self, checks: &[DoctorCheck]) -> io::Result<()> {
        if self.format == Format::Json {
            for check in checks {
                self.json_line(json!({
                    "type": "doctor_check",
                    "name": check.name,
                    "status": check.status.as_str(),
                    "detail": check.detail,
                }))?;
            }
            return Ok(());
        }
        for check in checks {
            writeln!(
                self.out,
                "{:<8} {:<13} {}",
                check.status.as_str(),
                check.name,
                check.detail
            )?;
        }
        let count = |status| checks.iter().filter(|c| c.status == status).count();
        match (count(CheckStatus::Problem), count(CheckStatus::Warning)) {
            (0, 0) => writeln!(self.status, "Ready to trace."),
            (0, warnings) => writeln!(self.status, "Ready to trace, with {warnings} warning(s)."),
            (problems, _) => writeln!(
                self.status,
                "Not ready to trace: {problems} problem(s) to fix."
            ),
        }
    }

    /// Reports the plan made by `check` for the script called `source`.
    pub fn check_report(&mut self, source: &str, report: &Plan) -> io::Result<()> {
        if self.format == Format::Json {
            return self.json_line(json!({
                "type": "check",
                "source": source,
                "params": report.params,
                "only_pid": report.pid,
                "probes": report.probes,
                "intervals_ms": report.intervals.iter().map(|d| d.as_millis() as u64).collect::<Vec<_>>(),
                "maps": report.maps.iter().map(json_map_meta).collect::<Vec<_>>(),
                "pairs": report.pairs.iter().map(|p| json!({
                    "name": p.name,
                    "nested": p.nested,
                    "key_types": p.key_types,
                    "keeps": p.keeps,
                    "handlers": p.handlers,
                    "start": p.start,
                    "end": p.end,
                })).collect::<Vec<_>>(),
                "limits": json_limits(&report.limits),
                "estimated_map_memory": report.estimated_map_memory,
                "cpus": report.cpus,
                "target": {
                    "hostname": report.target.hostname,
                    "kernel": report.target.kernel,
                    "arch": report.target.arch,
                },
                "hash": report.hash,
                "loaded": false,
            }));
        }
        writeln!(self.out, "script {source:?} is valid")?;
        writeln!(self.out, "probes:")?;
        for probe in &report.probes {
            writeln!(self.out, "  {probe}")?;
        }
        for period in &report.intervals {
            writeln!(
                self.out,
                "  interval: every {} (in userspace)",
                format_duration(*period)
            )?;
        }
        if let Some(pid) = report.pid {
            writeln!(self.out, "process: only {pid}")?;
        }
        if !report.params.is_empty() {
            let params: Vec<String> = report
                .params
                .iter()
                .map(|p| format!("{:?}", escape_text(p)))
                .collect();
            writeln!(self.out, "arguments: {}", params.join(" "))?;
        }
        if !report.maps.is_empty() {
            writeln!(self.out, "maps:")?;
            for map in &report.maps {
                let size = if map.declared {
                    format!(", {}({})", map.kind, map.max_entries)
                } else {
                    String::new()
                };
                writeln!(self.out, "  {} = {}{size}", describe_map(map), map.value)?;
            }
        }
        if !report.pairs.is_empty() {
            writeln!(self.out, "pairs:")?;
            for pair in &report.pairs {
                writeln!(self.out, "  {}", describe_pair(pair))?;
            }
        }
        let limits = &report.limits;
        let time = match limits.duration {
            Some(duration) => format!("stop after {}", format_duration(duration)),
            None => "no time limit".to_string(),
        };
        writeln!(
            self.out,
            "limits: {time}, {} probes, {} printf and print events, {} entries per map, {} of map memory",
            limits.max_probes,
            limits.max_events,
            limits.map_entries,
            format_bytes(limits.max_map_memory),
        )?;
        writeln!(
            self.out,
            "estimated map memory: {} on {} CPUs",
            format_bytes(report.estimated_map_memory),
            report.cpus,
        )?;
        let target = &report.target;
        writeln!(
            self.out,
            "host: {} (Linux {}, {})",
            escape_text(&target.hostname),
            escape_text(&target.kernel),
            escape_text(&target.arch)
        )?;
        writeln!(
            self.out,
            "plan hash: {} (run with --approved {} to refuse any change to this plan)",
            report.hash, report.hash
        )?;
        writeln!(self.out, "nothing was loaded or attached")
    }

    // Where `Human` output puts results, which are the text of `printf`, the
    // counts of pairs, and maps. Folded output only puts folded lines on
    // `out`, so this is `status` instead.
    fn results(&mut self) -> &mut dyn Write {
        match self.format {
            Format::Folded => &mut *self.status,
            Format::Human | Format::Json => &mut *self.out,
        }
    }

    fn human_message(&mut self, message: &Message) -> io::Result<()> {
        match message {
            Message::Started {
                probes,
                limits,
                excluded,
                only,
                ..
            } => {
                if let Some(pid) = only
                    && !probes.is_empty()
                {
                    writeln!(self.status, "Tracing only process {pid}.")?;
                }
                // Iterators include every process, so they don't exclude any.
                let excludes = probes.iter().any(|p| !p.starts_with("iter:"));
                if !excluded.is_empty() && excludes {
                    let list: Vec<String> = excluded
                        .iter()
                        .map(|p| format!("{} ({})", escape(&p.name), p.pid))
                        .collect();
                    writeln!(
                        self.status,
                        "Not tracing scry's own processes: {}. Use --include-self to trace them.",
                        list.join(", ")
                    )?;
                }
                let stopping = match limits.duration {
                    Some(duration) => format!(" Stopping after {}.", format_duration(duration)),
                    None => String::new(),
                };
                if probes.is_empty() {
                    return writeln!(self.status, "No probes to attach.{stopping}");
                }
                let list = if probes.len() <= 3 {
                    format!(": {}", probes.join(", "))
                } else {
                    String::new()
                };
                let plural = if probes.len() == 1 { "" } else { "s" };
                writeln!(
                    self.status,
                    "Attached {} probe{plural}{list}.{stopping}",
                    probes.len(),
                )
            }
            Message::Printf { format, args } => match self.render_printf(*format, args) {
                Some(text) => self.results().write_all(text.as_bytes()),
                None => writeln!(self.results(), "(an event with unknown format {format})"),
            },
            Message::Report {
                report,
                format,
                args,
            } => {
                let text = self.render_printf(*format, args).unwrap_or_default();
                writeln!(
                    self.status,
                    "{}:{}: {}: {}",
                    escape_text(&report.file),
                    report.line,
                    report.severity.as_str(),
                    text.strip_suffix('\n').unwrap_or(&text)
                )
            }
            Message::Map(snapshot) => self.human_map(snapshot),
            Message::Pair(stats) => {
                let mut parts = Vec::new();
                let unmatched = if stats.stopped {
                    "ended without a start (calls already under way when tracing began end this way)"
                } else {
                    "ended without a start"
                };
                // During the run, the open starts have just been listed above
                // this.
                let open = if stats.stopped { stats.open } else { 0 };
                for (count, what) in [
                    (stats.unmatched, unmatched),
                    (
                        stats.restarted,
                        "started again before ending, replacing the earlier start",
                    ),
                    (
                        stats.dropped,
                        "started but weren't kept, because the map was full (--map-entries)",
                    ),
                    (
                        stats.too_deep,
                        "started but weren't kept, because their key already had the most nested starts open",
                    ),
                    (open, "were still open when the run stopped"),
                ] {
                    if count > 0 {
                        parts.push(format!("{count} {what}"));
                    }
                }
                writeln!(
                    self.results(),
                    "pair {}{}: {}",
                    escape_text(&stats.name),
                    if stats.stopped { "" } else { " so far" },
                    parts.join("; ")
                )
            }
            Message::Warning { message, .. } => {
                self.warnings.push(message.clone());
                writeln!(self.status, "warning: {}.", escape_text(message))
            }
            Message::Detaching { probes } => writeln!(
                self.status,
                "Detaching {probes} probes; the kernel takes a moment for each."
            ),
            Message::Finished {
                reason,
                elapsed,
                lost_events,
                dropped_events,
                cut_loops,
            } => {
                if *cut_loops > 0 {
                    writeln!(
                        self.status,
                        "{cut_loops} {} stopped at the most passes allowed, before {} end.",
                        if *cut_loops == 1 { "loop" } else { "loops" },
                        if *cut_loops == 1 { "its" } else { "their" },
                    )?;
                }
                if *dropped_events > 0 {
                    writeln!(
                        self.status,
                        "Dropped {dropped_events} events because the connection couldn't keep up. \
                         Print less, or filter with a predicate."
                    )?;
                }
                if *lost_events > 0 {
                    writeln!(
                        self.status,
                        "Lost {lost_events} events because the ring buffer was full. \
                         Print less, or filter with a predicate."
                    )?;
                }
                for warning in &self.warnings {
                    writeln!(
                        self.status,
                        "warning: the results above may be incomplete: {}.",
                        escape_text(warning)
                    )?;
                }
                let why = match reason {
                    StopReason::TimeLimit => "the time limit was reached".to_string(),
                    StopReason::NothingToTrace => "no probes or intervals to wait for".to_string(),
                    StopReason::Signal { name } if name == "SIGINT" => "Ctrl-C".to_string(),
                    StopReason::Signal { name } => format!("received {name}"),
                    StopReason::Exit => "the script called exit()".to_string(),
                    StopReason::Disconnected => {
                        "the connection to this machine was lost; the agent detached the probes"
                            .to_string()
                    }
                    StopReason::EventLimit => format!(
                        "printed {} events, the limit; raise it with --max-events",
                        self.max_events
                    ),
                    StopReason::CommandExited {
                        code: Some(code), ..
                    } => {
                        format!("the command exited with status {code}")
                    }
                    StopReason::CommandExited {
                        signal: Some(signal),
                        ..
                    } => format!("the command was killed by {signal}"),
                    StopReason::CommandExited { .. } => "the command exited".to_string(),
                };
                writeln!(
                    self.status,
                    "Stopped after {} ({why}).",
                    format_elapsed(*elapsed)
                )
            }
        }
    }

    // Returns advice on how to make room in a map that was full.
    fn how_to_raise(&self, map: &str) -> &'static str {
        if self.declared.contains(map) {
            "raise the size the script declares for it"
        } else {
            "raise --map-entries"
        }
    }

    fn human_map(&mut self, snapshot: &MapSnapshot) -> io::Result<()> {
        let mut entries: Vec<&MapEntry> = snapshot.entries.iter().collect();
        if entries.is_empty() {
            writeln!(self.results(), "{}: (empty)", snapshot.name)?;
        }
        // Put the largest values last, where they stay visible on the screen.
        // Ties are ordered by key so that the output is stable.
        entries.sort_by(|a, b| {
            (a.value.magnitude().cmp(&b.value.magnitude())).then_with(|| a.key.cmp(&b.key))
        });
        if let Some(by) = snapshot.divided_by {
            writeln!(self.results(), "{}: values divided by {by}", snapshot.name)?;
        }
        let hidden = entries.len().saturating_sub(MAX_PRINTED_ENTRIES);
        if hidden > 0 {
            writeln!(
                self.results(),
                "{}: {hidden} entries with smaller values not shown",
                snapshot.name
            )?;
        }
        for (printed, entry) in entries[hidden..].iter().enumerate() {
            let name = entry_name(&snapshot.name, entry);
            // A blank line between histograms or series keeps the lines of
            // each key together. The last one is followed by the blank line
            // that ends the map.
            let drawn = matches!(
                entry.value,
                Aggregate::Hist(_)
                    | Aggregate::Lhist { .. }
                    | Aggregate::Llhist { .. }
                    | Aggregate::Tseries { .. }
            );
            if drawn && printed > 0 {
                writeln!(self.results())?;
            }
            let value = match &entry.value {
                Aggregate::Count(n) => n.to_string(),
                Aggregate::Sum(v) | Aggregate::Min(v) | Aggregate::Max(v) | Aggregate::Value(v) => {
                    value_text(v)
                }
                Aggregate::Avg { average, .. } => value_text(average),
                Aggregate::Stats {
                    count,
                    average,
                    total,
                } => format!(
                    "count {count}, average {}, total {}",
                    value_text(average),
                    value_text(total)
                ),
                Aggregate::Age(ns) => format!("open for {}", format_age(*ns)),
                Aggregate::Hist(buckets) => {
                    writeln!(self.results(), "{name}:")?;
                    self.results()
                        .write_all(histogram(buckets, bucket_label).as_bytes())?;
                    continue;
                }
                Aggregate::Tseries { interval, points } => {
                    writeln!(self.results(), "{name}:")?;
                    self.results()
                        .write_all(series(*interval, points).as_bytes())?;
                    continue;
                }
                Aggregate::Lhist { linear, buckets } => {
                    writeln!(self.results(), "{name}:")?;
                    let label = |index| range_label(linear.range(index));
                    self.results()
                        .write_all(histogram(buckets, label).as_bytes())?;
                    continue;
                }
                Aggregate::Llhist { log, buckets } => {
                    writeln!(self.results(), "{name}:")?;
                    let label = |index| range_label(log.range(index));
                    self.results()
                        .write_all(histogram(buckets, label).as_bytes())?;
                    continue;
                }
            };
            writeln!(self.results(), "{name}: {value}")?;
        }
        if snapshot.failed_updates > 0 {
            let how = self.how_to_raise(&snapshot.name);
            writeln!(
                self.results(),
                "{}: {} events were not counted because the map was full ({})",
                snapshot.name,
                snapshot.failed_updates,
                how
            )?;
        }
        if snapshot.evicted {
            writeln!(self.results(), "{}", evicted_text(&snapshot.name))?;
        }
        writeln!(self.results())
    }

    // Writes a message for folded output. Maps that can be folded go to `out`.
    // Everything else that `Human` would write there goes to `status`, so that
    // `out` only has folded lines.
    fn folded_message(&mut self, message: &Message) -> io::Result<()> {
        let Message::Map(snapshot) = message else {
            return self.human_message(message);
        };
        let map = self.folded_roots.then_some(snapshot.name.as_str());
        let roots: Vec<&str> = self.host.as_deref().into_iter().chain(map).collect();
        let mut stacks: HashMap<String, u64> = HashMap::new();
        let mut unfolded = 0;
        for entry in &snapshot.entries {
            match folded::fold(entry, &roots) {
                Some((stack, count)) => {
                    let total = stacks.entry(stack).or_default();
                    *total = total.saturating_add(count);
                }
                None if entry.value.magnitude() == 0 => {}
                None => unfolded += 1,
            }
        }
        // Order by count, largest first, and then by stack so that the output
        // is stable.
        let mut stacks: Vec<(String, u64)> = stacks.into_iter().collect();
        stacks.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        for (stack, count) in stacks {
            writeln!(self.out, "{stack} {count}")?;
        }
        if unfolded > 0 {
            writeln!(
                self.status,
                "{}: {unfolded} entries not printed, since folded output takes only counts and sums of zero or more",
                snapshot.name
            )?;
        }
        if let Some(by) = snapshot.divided_by {
            writeln!(self.status, "{}: values divided by {by}", snapshot.name)?;
        }
        if snapshot.failed_updates > 0 {
            writeln!(
                self.status,
                "{}: {} events were not counted because the map was full ({})",
                snapshot.name,
                snapshot.failed_updates,
                self.how_to_raise(&snapshot.name)
            )?;
        }
        if snapshot.evicted {
            writeln!(self.status, "{}", evicted_text(&snapshot.name))?;
        }
        Ok(())
    }

    fn json_line(&mut self, mut value: Json) -> io::Result<()> {
        // Put the schema first in every object, so that readers see it early.
        let mut object = serde_json::Map::new();
        object.insert("schema".to_string(), json!(SCHEMA));
        if let Some(host) = &self.host {
            object.insert("host".to_string(), json!(host));
        }
        if let Json::Object(fields) = &mut value {
            object.append(fields);
        }
        writeln!(self.out, "{}", escape_json(&Json::Object(object)))
    }
}

impl Output<'_> {
    fn json_message(&self, message: &Message) -> Json {
        match message {
            Message::Started {
                probes,
                maps,
                formats,
                limits,
                estimated_map_memory,
                excluded,
                only,
                ..
            } => json!({
                "type": "started",
                "probes": probes,
                "maps": maps.iter().map(json_map_meta).collect::<Vec<_>>(),
                "formats": formats,
                "limits": json_limits(limits),
                "estimated_map_memory": estimated_map_memory,
                "excluded": excluded
                    .iter()
                    .map(|p| json!({ "pid": p.pid, "name": escape(&p.name) }))
                    .collect::<Vec<_>>(),
                "only_pid": only,
            }),
            // The text is included for convenience. The traced values also
            // have their own fields, so readers never have to parse them out
            // of the text.
            Message::Printf { format, args } => json!({
                "type": "printf",
                "format": format,
                "text": self.render_printf(*format, args),
                "args": args.iter().map(json_value).collect::<Vec<_>>(),
            }),
            // This isn't called `error` or `warning`, because those are for
            // scry's own messages.
            Message::Report {
                report,
                format,
                args,
            } => json!({
                "type": match report.severity {
                    Severity::Error => "errorf",
                    Severity::Warning => "warnf",
                },
                "source": report.file,
                "line": report.line,
                "format": format,
                "text": self.render_printf(*format, args),
                "args": args.iter().map(json_value).collect::<Vec<_>>(),
            }),
            Message::Warning { code, message } => json!({
                "type": "warning",
                "code": code,
                "message": message,
            }),
            Message::Detaching { probes } => json!({
                "type": "detaching",
                "probes": probes,
            }),
            Message::Pair(stats) => json!({
                "type": "pair",
                "name": stats.name,
                "stopped": stats.stopped,
                "open": stats.open,
                "restarted": stats.restarted,
                "unmatched": stats.unmatched,
                "dropped": stats.dropped,
                "too_deep": stats.too_deep,
            }),
            Message::Map(snapshot) => {
                let mut entries: Vec<&MapEntry> = snapshot.entries.iter().collect();
                entries.sort_by(|a, b| {
                    (b.value.magnitude().cmp(&a.value.magnitude())).then_with(|| a.key.cmp(&b.key))
                });
                let mut map = json!({
                    "type": "map",
                    "name": snapshot.name,
                    "entries": entries.iter().map(|e| json_entry(e)).collect::<Vec<_>>(),
                    "failed_updates": snapshot.failed_updates,
                });
                // This is only added after `normalize()`, so that the JSON of
                // other maps doesn't change.
                if let Some(by) = snapshot.divided_by {
                    map["divided_by"] = json!(by);
                }
                // This is only added for maps that evicted entries, for the
                // same reason.
                if snapshot.evicted {
                    map["may_have_evicted"] = json!(true);
                }
                map
            }
            Message::Finished {
                reason,
                elapsed,
                lost_events,
                dropped_events,
                cut_loops,
            } => {
                let exit_code = match reason {
                    StopReason::CommandExited { code, .. } => *code,
                    _ => None,
                };
                let (reason, signal) = json_stop_reason(reason);
                json!({
                    "type": "finished",
                    "reason": reason,
                    "signal": signal,
                    "exit_code": exit_code,
                    "elapsed_ms": elapsed.as_millis() as u64,
                    "lost_events": lost_events,
                    "dropped_events": dropped_events,
                    "cut_loops": cut_loops,
                })
            }
        }
    }
}

// Describes a pair, such as
// `read[uint] = kprobe:vfs_read -> kretprobe:vfs_read, keeps fd, 2 handlers`.
// Long lists of probes are shortened.
fn describe_pair(pair: &PairMeta) -> String {
    let probes = |names: &[String]| match names {
        [] => "nothing".to_string(),
        [one] => one.clone(),
        [first, rest @ ..] => format!("{first} and {} more", rest.len()),
    };
    let mut text = format!(
        "{}{}[{}] = {} -> {}",
        if pair.nested { "nested " } else { "" },
        pair.name,
        pair.key_types.join(", "),
        probes(&pair.start),
        probes(&pair.end)
    );
    if !pair.keeps.is_empty() {
        text.push_str(&format!(", keeps {}", pair.keeps.join(", ")));
    }
    text.push_str(&match pair.handlers {
        0 => ", no handlers".to_string(),
        1 => ", 1 handler".to_string(),
        n => format!(", {n} handlers"),
    });
    text
}

fn json_map_meta(map: &MapMeta) -> Json {
    json!({
        "name": map.name,
        "key_types": map.key_types,
        "value": map.value,
        "kind": map.kind,
        "max_entries": map.max_entries,
        "declared": map.declared,
    })
}

// Returns the key of an entry, and its value under the name of the aggregate:
// `"count": 3`, `"sum": -4`, or `"avg": 2, "count": 5`.
fn json_entry(entry: &MapEntry) -> Json {
    let key = entry.key.iter().map(json_value).collect::<Vec<_>>();
    match &entry.value {
        Aggregate::Count(n) => json!({ "key": key, "count": n }),
        Aggregate::Sum(v) => json!({ "key": key, "sum": json_value(v) }),
        Aggregate::Min(v) => json!({ "key": key, "min": json_value(v) }),
        Aggregate::Max(v) => json!({ "key": key, "max": json_value(v) }),
        Aggregate::Value(v) => json!({ "key": key, "value": json_value(v) }),
        Aggregate::Age(ns) => json!({ "key": key, "age_ns": ns }),
        Aggregate::Avg { average, count } => {
            json!({ "key": key, "avg": json_value(average), "count": count })
        }
        Aggregate::Stats {
            count,
            average,
            total,
        } => {
            json!({ "key": key, "count": count, "avg": json_value(average), "total": json_value(total) })
        }
        Aggregate::Hist(buckets) => {
            let buckets = buckets
                .iter()
                .map(|b| {
                    let (min, max) = b.range();
                    json!({ "min": json_int(min), "max": json_int(max), "count": b.count })
                })
                .collect::<Vec<_>>();
            json!({ "key": key, "hist": buckets })
        }
        Aggregate::Tseries { interval, points } => {
            let points = points
                .iter()
                .map(|p| json!({ "start_ns": p.start, "time": p.time, "value": json_value(&p.value) }))
                .collect::<Vec<_>>();
            json!({ "key": key, "interval_ns": interval, "tseries": points })
        }
        Aggregate::Lhist { linear, buckets } => {
            let buckets = buckets
                .iter()
                .map(|b| {
                    let (min, max) = linear.range(b.index);
                    json!({ "min": min.map(json_int), "max": max.map(json_int), "count": b.count })
                })
                .collect::<Vec<_>>();
            json!({ "key": key, "lhist": buckets })
        }
        Aggregate::Llhist { log, buckets } => {
            let buckets = buckets
                .iter()
                .map(|b| {
                    let (min, max) = log.range(b.index);
                    json!({ "min": min.map(json_int), "max": max.map(json_int), "count": b.count })
                })
                .collect::<Vec<_>>();
            json!({ "key": key, "llhist": buckets })
        }
    }
}

// Bucket bounds always fit an i64 or a u64.
fn json_int(n: i128) -> Json {
    match i64::try_from(n) {
        Ok(n) => json!(n),
        Err(_) => json!(n as u64),
    }
}

/// The length of the longest bar in a histogram.
const BAR_WIDTH: u64 = 40;

/// Draws a histogram with one line per bucket, from the first to the last one
/// that has a count. Empty buckets between those are drawn too, so that the
/// scale stays even.
fn histogram(buckets: &[Bucket], bucket_label: impl Fn(u32) -> String) -> String {
    let (Some(first), Some(last)) = (buckets.first(), buckets.last()) else {
        return String::new();
    };
    let largest = buckets.iter().map(|b| b.count).max().unwrap_or(0).max(1);
    let mut text = String::new();
    for index in first.index..=last.index {
        let count = buckets
            .iter()
            .find(|b| b.index == index)
            .map_or(0, |b| b.count);
        let label = bucket_label(index);
        // Round up, so that every bucket with a count shows at least one mark.
        let marks = (u128::from(count) * u128::from(BAR_WIDTH)).div_ceil(u128::from(largest));
        let bar = "@".repeat(marks as usize);
        text.push_str(&format!(
            "{label:<16} {count:>8} |{bar:<width$}|\n",
            width = BAR_WIDTH as usize
        ));
    }
    text
}

/// Draws a time series with one line per interval that has a value. The bars
/// are scaled to the value furthest from 0, and drawn with `-` for negative
/// values. Where intervals without a value were left out, a line says how
/// many.
fn series(interval: u64, points: &[Point]) -> String {
    let number = |point: &Point| match point.value {
        Value::Int(n) => i128::from(n),
        Value::Uint(n) => i128::from(n),
        _ => 0,
    };
    let largest = points
        .iter()
        .map(|p| number(p).unsigned_abs())
        .max()
        .unwrap_or(0)
        .max(1);
    let mut text = String::new();
    let mut previous: Option<&Point> = None;
    for point in points {
        if let Some(previous) = previous {
            let passed = point.start.saturating_sub(previous.start) / interval.max(1);
            if passed > 1 {
                text.push_str(&format!("{:<16} {:>8}\n", "...", passed - 1));
            }
        }
        previous = Some(point);
        let value = number(point);
        let marks = (value.unsigned_abs() * u128::from(BAR_WIDTH)).div_ceil(largest);
        let mark = if value < 0 { "-" } else { "@" };
        text.push_str(&format!(
            "{:<16} {value:>8} |{:<width$}|\n",
            escape_text(&point.time),
            mark.repeat(marks as usize),
            width = BAR_WIDTH as usize
        ));
    }
    text
}

// Returns the label for a bucket with this smallest and largest value:
// `(..., 0)` for the bucket below the smallest bound, `[0, 10)` and so on, and
// `[100, ...)` for the bucket from the largest bound up.
fn range_label(range: (Option<i128>, Option<i128>)) -> String {
    match range {
        (None, Some(high)) => format!("(..., {})", high + 1),
        (Some(low), None) => format!("[{low}, ...)"),
        (Some(low), Some(high)) if low == high => format!("[{low}]"),
        (Some(low), Some(high)) => format!("[{low}, {})", high + 1),
        (None, None) => unreachable!("every bucket has a bound"),
    }
}

// Returns the label for a power-of-two bucket: `(..., 0)` for negative values,
// `[0]`, `[1]`, then `[2, 4)`, `[1K, 2K)` and so on, with suffixes for powers
// of 1024.
fn bucket_label(index: u32) -> String {
    match index {
        0 => "(..., 0)".to_string(),
        1 => "[0]".to_string(),
        2 => "[1]".to_string(),
        k => format!("[{}, {})", power_of_two(k - 2), power_of_two(k - 1)),
    }
}

// Formats 2^p with a K, M, G, T, P or E suffix, such as `4`, `1K` or `16E`.
fn power_of_two(p: u32) -> String {
    const SUFFIXES: [&str; 7] = ["", "K", "M", "G", "T", "P", "E"];
    format!("{}{}", 1u64 << (p % 10), SUFFIXES[(p / 10) as usize])
}

/// Returns the JSON name for why a run stopped, and the name of the signal if
/// it was stopped by one.
pub fn json_stop_reason(reason: &StopReason) -> (&'static str, Option<&str>) {
    match reason {
        StopReason::TimeLimit => ("time_limit", None),
        StopReason::NothingToTrace => ("nothing_to_trace", None),
        StopReason::Signal { name } => ("signal", Some(name)),
        StopReason::Exit => ("exit", None),
        StopReason::EventLimit => ("event_limit", None),
        StopReason::Disconnected => ("disconnected", None),
        StopReason::CommandExited { signal, .. } => ("command_exited", signal.as_deref()),
    }
}

/// Returns limits as JSON.
pub fn json_limits(limits: &Limits) -> Json {
    json!({
        "duration_ms": limits.duration.map(|d| d.as_millis() as u64),
        "map_entries": limits.map_entries,
        "max_map_memory": limits.max_map_memory,
        "max_events": limits.max_events,
        "max_probes": limits.max_probes,
    })
}

// Returns a value as JSON. Strings become JSON strings, with U+FFFD for bytes
// that aren't valid UTF-8.
fn json_value(value: &Value) -> Json {
    match value {
        Value::Int(n) => json!(n),
        Value::Uint(n) => json!(n),
        Value::Str(bytes) => json!(String::from_utf8_lossy(bytes)),
        Value::Stack { frames, lost } => json!({ "frames": frames, "lost": lost }),
        Value::Bytes(bytes) => json!({ "hex": hex(bytes) }),
        Value::Tuple(items) => Json::Array(items.iter().map(json_value).collect()),
    }
}

fn evicted_text(name: &str) -> String {
    format!(
        "{name}: may have evicted entries to make room for others, so some keys may be missing \
         or count too little (raise the size the script declares for it)"
    )
}

fn describe_map(map: &MapMeta) -> String {
    if map.key_types.is_empty() {
        map.name.clone()
    } else {
        format!("{}[{}]", map.name, map.key_types.join(", "))
    }
}

// Formats an integer value. Strings don't appear as map values.
fn value_text(value: &Value) -> String {
    match value {
        Value::Int(n) => n.to_string(),
        Value::Uint(n) => n.to_string(),
        Value::Str(bytes) => escape(bytes),
        Value::Stack { .. } | Value::Bytes(_) | Value::Tuple(_) => key_text(value),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// Formats one part of a key. A stack has one indented line per frame.
fn key_text(value: &Value) -> String {
    match value {
        Value::Int(n) => n.to_string(),
        Value::Uint(n) => n.to_string(),
        Value::Str(bytes) => escape(bytes),
        Value::Bytes(bytes) => crate::format::escape_raw(bytes),
        Value::Tuple(items) => crate::format::tuple_text(items),
        Value::Stack {
            lost: Some(reason), ..
        } => format!("<stack lost: {}>", escape(reason.as_bytes())),
        Value::Stack { frames, .. } if frames.is_empty() => "<empty stack>".to_string(),
        Value::Stack { frames, .. } => {
            frames
                .iter()
                .map(|frame| format!("\n    {}", escape(frame.as_bytes())))
                .collect::<String>()
                + "\n"
        }
    }
}

// Formats the name of an entry: `@name[key, key]`, or just `@name` for a map
// with no key.
fn entry_name(map: &str, entry: &MapEntry) -> String {
    if entry.key.is_empty() {
        return map.to_string();
    }
    let parts: Vec<String> = entry.key.iter().map(key_text).collect();
    format!("{map}[{}]", parts.join(", "))
}

/// Escapes the control characters and invisible characters in text that came
/// from another host, such as an error message or a `printf` format. Newlines,
/// tabs and backslashes are kept, because such text uses them normally.
pub fn escape_text(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        match c {
            '\n' | '\t' | '\\' => out.push(c),
            c if c.is_control() || is_invisible(c) => {
                out.push_str(&escape(c.encode_utf8(&mut [0; 4]).as_bytes()))
            }
            c => out.push(c),
        }
    }
    out
}

/// Makes traced bytes safe to print to a terminal. Control characters,
/// backslashes, and invisible or reordering Unicode characters become escapes,
/// and bytes that aren't UTF-8 become `\xNN`.
pub fn escape(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\t' => out.push_str("\\t"),
                '\r' => out.push_str("\\r"),
                c if (c as u32) < 0x80 && c.is_control() => {
                    out.push_str(&format!("\\x{:02x}", c as u32))
                }
                c if c.is_control() || is_invisible(c) => {
                    out.push_str(&format!("\\u{{{:x}}}", c as u32))
                }
                c => out.push(c),
            }
        }
        for byte in chunk.invalid() {
            out.push_str(&format!("\\x{byte:02x}"));
        }
    }
    out
}

// Writes a JSON value on one line. serde_json only escapes the control
// characters below U+0020, but terminals also act on those from U+007F, and
// reorder text at bidirectional overrides. These can only be inside strings,
// where an escape stands for the same character, so readers see no difference.
fn escape_json(value: &Json) -> String {
    let mut out = String::new();
    for c in value.to_string().chars() {
        if c.is_control() || is_invisible(c) {
            out.push_str(&format!("\\u{:04x}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

// Whether a character is invisible but changes how the text around it is
// displayed. These are zero-width characters, bidirectional overrides and
// isolates, and the byte order mark.
fn is_invisible(c: char) -> bool {
    matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
}

/// Formats a limit such as `30s`, `5m` or `1h30m`.
pub fn format_duration(duration: Duration) -> String {
    let secs = duration.as_secs();
    if duration.subsec_millis() != 0 || secs == 0 {
        return format!("{}ms", duration.as_millis());
    }
    let (h, m, s) = (secs / 3600, secs / 60 % 60, secs % 60);
    let mut out = String::new();
    for (value, unit) in [(h, "h"), (m, "m"), (s, "s")] {
        if value > 0 {
            out.push_str(&format!("{value}{unit}"));
        }
    }
    out
}

// Formats a measured time to a tenth of a second, such as `4.2s`.
fn format_elapsed(elapsed: Duration) -> String {
    format!("{:.1}s", elapsed.as_secs_f64())
}

// Formats an age in the largest unit that keeps it readable: `850us`,
// `12.3ms`, `4.0s`, `2m30s`.
fn format_age(ns: u64) -> String {
    match ns {
        0..1_000_000 => format!("{}us", ns / 1_000),
        1_000_000..1_000_000_000 => format!("{:.1}ms", ns as f64 / 1e6),
        1_000_000_000..60_000_000_000 => format!("{:.1}s", ns as f64 / 1e9),
        _ => format!("{}m{}s", ns / 60_000_000_000, ns / 1_000_000_000 % 60),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn describes_pairs() {
        let mut pair = PairMeta {
            name: "read".to_string(),
            nested: false,
            key_types: vec!["uint".to_string()],
            keeps: vec!["fd".to_string(), "count".to_string()],
            handlers: 2,
            start: vec!["kprobe:vfs_read".to_string()],
            end: vec!["kretprobe:vfs_read".to_string()],
        };
        assert_eq!(
            super::describe_pair(&pair),
            "read[uint] = kprobe:vfs_read -> kretprobe:vfs_read, keeps fd, count, 2 handlers"
        );
        pair.keeps.clear();
        pair.handlers = 0;
        pair.start.push("kprobe:vfs_readv".to_string());
        assert_eq!(
            super::describe_pair(&pair),
            "read[uint] = kprobe:vfs_read and 1 more -> kretprobe:vfs_read, no handlers"
        );
    }

    #[test]
    fn prints_pair_counts() {
        let stats = |stopped| {
            Message::Pair(crate::protocol::PairStats {
                name: "read".to_string(),
                stopped,
                open: 4,
                restarted: 0,
                unmatched: 2,
                dropped: 1,
                too_deep: 0,
            })
        };
        let (out, _) = render(Format::Human, &[stats(false), stats(true)]);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(
            lines[0],
            "pair read so far: 2 ended without a start; 1 started but weren't kept, because the map was full (--map-entries)"
        );
        assert!(
            lines[1].starts_with("pair read: 2 ended without a start (calls already under way"),
            "{}",
            lines[1]
        );
        assert!(
            lines[1].ends_with("; 4 were still open when the run stopped"),
            "{}",
            lines[1]
        );
    }

    #[test]
    fn formats_ages() {
        assert_eq!(super::format_age(850_000), "850us");
        assert_eq!(super::format_age(12_345_678), "12.3ms");
        assert_eq!(super::format_age(4_000_000_000), "4.0s");
        assert_eq!(super::format_age(150_000_000_000), "2m30s");
    }

    use super::*;
    use crate::protocol::LogLinear;
    use crate::protocol::{Process, Report};
    use crate::syntax::diagnostic::Code;
    use crate::syntax::span::Span;

    fn limits() -> Limits {
        Limits {
            duration: Some(Duration::from_secs(30)),
            map_entries: 4096,
            max_map_memory: 64 << 20,
            max_events: 10_000,
            max_probes: 100,
        }
    }

    fn started() -> Message {
        Message::Started {
            version: crate::protocol::VERSION.to_string(),
            probes: vec!["tracepoint:raw_syscalls:sys_enter".to_string()],
            maps: vec![MapMeta {
                name: "@".to_string(),
                key_types: vec!["string[16]".to_string()],
                value: "count()".to_string(),
                kind: "percpuhash".to_string(),
                max_entries: 4096,
                declared: false,
            }],
            formats: vec!["%s: %d\n".to_string()],
            limits: limits(),
            estimated_map_memory: 2048,
            excluded: vec![Process {
                pid: 42,
                name: b"scry".to_vec(),
            }],
            only: None,
        }
    }

    fn snapshot(entries: Vec<(Vec<Value>, u64)>, failed_updates: u64) -> Message {
        Message::Map(MapSnapshot {
            name: "@".to_string(),
            entries: entries
                .into_iter()
                .map(|(key, count)| MapEntry {
                    key,
                    value: Aggregate::Count(count),
                })
                .collect(),
            failed_updates,
            evicted: false,
            divided_by: None,
        })
    }

    fn finished(reason: StopReason) -> Message {
        Message::Finished {
            reason,
            elapsed: Duration::from_millis(4210),
            lost_events: 0,
            dropped_events: 0,
            cut_loops: 0,
        }
    }

    fn printf(comm: &[u8], n: i64) -> Message {
        Message::Printf {
            format: 0,
            args: vec![Value::Str(comm.to_vec()), Value::Int(n)],
        }
    }

    #[test]
    fn prints_printf_events_and_why_the_run_stopped() {
        let (out, status) = render(
            Format::Human,
            &[
                started(),
                printf(b"bash", -1),
                printf(b"\x1b[2Jevil", 2),
                Message::Printf {
                    format: 9,
                    args: vec![],
                },
                Message::Finished {
                    reason: StopReason::EventLimit,
                    elapsed: Duration::from_secs(1),
                    lost_events: 3,
                    dropped_events: 2,
                    cut_loops: 1,
                },
            ],
        );
        assert_eq!(
            out,
            "bash: -1\n\\x1b[2Jevil: 2\n(an event with unknown format 9)\n"
        );
        assert!(status.ends_with(
            "1 loop stopped at the most passes allowed, before its end.\n\
             Dropped 2 events because the connection couldn't keep up. Print less, or filter with a predicate.\n\
             Lost 3 events because the ring buffer was full. Print less, or filter with a predicate.\n\
             Stopped after 1.0s (printed 10000 events, the limit; raise it with --max-events).\n"
        ), "{status}");
        let (_, status) = render(Format::Human, &[started(), finished(StopReason::Exit)]);
        assert!(
            status.ends_with("(the script called exit()).\n"),
            "{status}"
        );
    }

    #[test]
    fn draws_a_time_series() {
        let point = |start, time: &str, value| Point {
            start,
            time: time.to_string(),
            value: Value::Int(value),
        };
        let map = Message::Map(MapSnapshot {
            name: "@t".to_string(),
            entries: vec![MapEntry {
                key: vec![],
                value: Aggregate::Tseries {
                    interval: 1_000,
                    points: vec![
                        point(5_000, "10:00:05.000", 20),
                        point(6_000, "10:00:06.000", -10),
                        point(9_000, "\u{1b}[31m", 1),
                    ],
                },
            }],
            failed_updates: 0,
            evicted: false,
            divided_by: None,
        });
        let (out, _) = render(Format::Human, std::slice::from_ref(&map));
        let bar = |marks: &str| format!("|{marks:<40}|");
        assert_eq!(
            out,
            format!(
                "@t:\n{:<16} {:>8} {}\n{:<16} {:>8} {}\n{:<16} {:>8}\n{:<16} {:>8} {}\n\n",
                "10:00:05.000",
                20,
                bar(&"@".repeat(40)),
                "10:00:06.000",
                -10,
                bar(&"-".repeat(20)),
                "...",
                2,
                "\\x1b[31m",
                1,
                bar("@@"),
            )
        );
        let (out, _) = render(Format::Json, &[map]);
        let line: Json = serde_json::from_str(&out).unwrap();
        let entry = &line["entries"][0];
        assert_eq!(entry["interval_ns"], 1_000);
        assert_eq!(
            entry["tseries"][1],
            json!({"start_ns": 6_000, "time": "10:00:06.000", "value": -10})
        );
    }

    #[test]
    fn reports_errorf_and_warnf_apart_from_results() {
        let report = |severity| Message::Report {
            report: Report {
                severity,
                file: "slow.scry".to_string(),
                line: 3,
            },
            format: 0,
            args: vec![Value::Str(b"a\x1b[31m\n".to_vec()), Value::Int(7)],
        };
        let messages = [
            started(),
            report(Severity::Error),
            report(Severity::Warning),
        ];
        for format in [Format::Human, Format::Folded] {
            let (out, status) = render(format, &messages);
            assert_eq!(out, "");
            assert!(
                status.ends_with(
                    "slow.scry:3: error: a\\x1b[31m\\n: 7\nslow.scry:3: warning: a\\x1b[31m\\n: 7\n"
                ),
                "{status}"
            );
        }
        let (out, _) = render(Format::Json, &messages);
        let line: Json = serde_json::from_str(out.lines().nth(1).unwrap()).unwrap();
        assert_eq!(
            line,
            json!({
                "schema": 1, "type": "errorf", "source": "slow.scry", "line": 3, "format": 0,
                "text": "a\\x1b[31m\\n: 7\n", "args": ["a\u{1b}[31m\n", 7],
            })
        );
    }

    #[test]
    fn says_when_detaching_takes_a_while() {
        let detaching = Message::Detaching { probes: 358 };
        let (_, status) = render(Format::Human, &[started(), detaching.clone()]);
        assert!(
            status.ends_with("Detaching 358 probes; the kernel takes a moment for each.\n"),
            "{status}"
        );
        let (out, _) = render(Format::Json, &[detaching]);
        assert_eq!(
            out,
            "{\"schema\":1,\"type\":\"detaching\",\"probes\":358}\n"
        );
    }

    #[test]
    fn writes_printf_events_as_json() {
        let (out, _) = render(
            Format::Json,
            &[started(), printf(b"bash", 7), finished(StopReason::Exit)],
        );
        let lines: Vec<Json> = out
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(
            lines[1],
            json!({"schema": 1, "type": "printf", "format": 0, "text": "bash: 7\n", "args": ["bash", 7]})
        );
        assert_eq!(lines[2]["reason"], "exit");
        assert_eq!(lines[2]["lost_events"], 0);
    }

    fn render(format: Format, messages: &[Message]) -> (String, String) {
        let (mut out, mut status) = (Vec::new(), Vec::new());
        let mut output = Output::new(format, &mut out, &mut status);
        for message in messages {
            output.message(message).unwrap();
        }
        (
            String::from_utf8(out).unwrap(),
            String::from_utf8(status).unwrap(),
        )
    }

    fn comm(name: &[u8]) -> Vec<Value> {
        vec![Value::Str(name.to_vec())]
    }

    #[test]
    fn prints_a_run_for_people() {
        let (out, status) = render(
            Format::Human,
            &[
                started(),
                snapshot(vec![(comm(b"sshd"), 340), (comm(b"bash"), 12)], 0),
                finished(StopReason::Signal {
                    name: "SIGINT".to_string(),
                }),
            ],
        );
        assert_eq!(out, "@[bash]: 12\n@[sshd]: 340\n\n");
        assert_eq!(
            status,
            "Not tracing scry's own processes: scry (42). Use --include-self to trace them.\n\
             Attached 1 probe: tracepoint:raw_syscalls:sys_enter. Stopping after 30s.\n\
             Stopped after 4.2s (Ctrl-C).\n"
        );
    }

    #[test]
    fn says_nothing_about_stopping_without_a_time_limit() {
        let Message::Started {
            version,
            probes,
            maps,
            formats,
            estimated_map_memory,
            ..
        } = started()
        else {
            unreachable!()
        };
        let unlimited = |probes: Vec<String>| Message::Started {
            version: version.clone(),
            probes,
            maps: maps.clone(),
            formats: formats.clone(),
            limits: Limits {
                duration: None,
                ..limits()
            },
            estimated_map_memory,
            excluded: Vec::new(),
            only: None,
        };
        let (_, status) = render(
            Format::Human,
            &[
                unlimited(probes),
                unlimited(Vec::new()),
                finished(StopReason::NothingToTrace),
            ],
        );
        assert_eq!(
            status,
            "Attached 1 probe: tracepoint:raw_syscalls:sys_enter.\n\
             No probes to attach.\n\
             Stopped after 4.2s (no probes or intervals to wait for).\n"
        );
        let (out, _) = render(Format::Json, &[unlimited(Vec::new())]);
        assert!(out.contains(r#""duration_ms":null"#), "{out}");
    }

    #[test]
    fn prints_keys_of_every_shape() {
        let (out, _) = render(
            Format::Human,
            &[
                Message::Map(MapSnapshot {
                    name: "@total".to_string(),
                    entries: vec![MapEntry {
                        key: Vec::new(),
                        value: Aggregate::Count(7),
                    }],
                    failed_updates: 0,
                    evicted: false,
                    divided_by: None,
                }),
                snapshot(
                    vec![(vec![Value::Int(42), Value::Str(b"bash".to_vec())], 3)],
                    0,
                ),
                snapshot(Vec::new(), 0),
            ],
        );
        assert_eq!(out, "@total: 7\n\n@[42, bash]: 3\n\n@: (empty)\n\n");
    }

    #[test]
    fn says_what_normalize_divided_by() {
        let divided = Message::Map(MapSnapshot {
            name: "@kib".to_string(),
            entries: vec![MapEntry {
                key: Vec::new(),
                value: Aggregate::Sum(Value::Uint(3)),
            }],
            failed_updates: 0,
            evicted: false,
            divided_by: Some(1024),
        });
        let (out, _) = render(Format::Human, std::slice::from_ref(&divided));
        assert_eq!(out, "@kib: values divided by 1024\n@kib: 3\n\n");
        let (out, _) = render(Format::Json, &[divided]);
        assert!(out.contains(r#""divided_by":1024"#), "{out}");
    }

    #[test]
    fn prints_a_frame_per_line() {
        let entry = |key| MapEntry {
            key,
            value: Aggregate::Count(3),
        };
        let stack = Value::Stack {
            frames: vec!["vfs_read+0x5".to_string(), "evil\x1b[2J".to_string()],
            lost: None,
        };
        assert_eq!(
            entry_name("@", &entry(vec![stack.clone(), Value::Uint(1)])),
            "@[\n    vfs_read+0x5\n    evil\\x1b[2J\n, 1]"
        );
        let lost = Value::Stack {
            frames: Vec::new(),
            lost: Some("the kernel couldn't walk the stack".to_string()),
        };
        assert_eq!(
            entry_name("@", &entry(vec![lost])),
            "@[<stack lost: the kernel couldn't walk the stack>]"
        );
        assert_eq!(
            json_value(&stack),
            json!({ "frames": ["vfs_read+0x5", "evil\u{1b}[2J"], "lost": null })
        );
    }

    #[test]
    fn shows_tuples_as_text_and_json_arrays() {
        let tuple = Value::Tuple(vec![Value::Int(-3), Value::Str(b"evil\x1b[2J".to_vec())]);
        assert_eq!(value_text(&tuple), "(-3, evil\\x1b[2J)");
        assert_eq!(json_value(&tuple), json!([-3, "evil\u{1b}[2J"]));
    }

    #[test]
    fn prints_only_folded_stacks_on_out() {
        let printf = Message::Printf {
            format: 0,
            args: vec![Value::Str(b"bash".to_vec()), Value::Int(3)],
        };
        let messages = [
            started(),
            printf,
            snapshot(vec![(comm(b"sshd"), 340), (comm(b"bash"), 12)], 5),
            finished(StopReason::Exit),
        ];
        let (out, status) = render(Format::Folded, &messages);
        assert_eq!(out, "sshd 340\nbash 12\n");
        assert!(status.contains("bash: 3\n"), "{status}");
        assert!(status.contains("@: 5 events were not counted"), "{status}");
        assert!(status.contains("Stopped after"), "{status}");
    }

    #[test]
    fn folds_each_map_under_its_name_when_there_are_several() {
        let mut started = started();
        if let Message::Started { maps, .. } = &mut started {
            maps.push(MapMeta {
                name: "@bytes".to_string(),
                key_types: vec!["string[16]".to_string()],
                value: "sum(uint)".to_string(),
                kind: "percpuhash".to_string(),
                max_entries: 4096,
                declared: false,
            });
        }
        let (out, _) = render(
            Format::Folded,
            &[started, snapshot(vec![(comm(b"sshd"), 340)], 0)],
        );
        assert_eq!(out, "@;sshd 340\n");
    }

    #[test]
    fn adds_up_stacks_that_differ_only_in_offsets() {
        let stack = |frame: &str| Value::Stack {
            frames: vec![frame.to_string()],
            lost: None,
        };
        let entries = vec![
            (vec![stack("vfs_read+0x1")], 2),
            (vec![stack("vfs_read+0x2")], 3),
            (vec![stack("vfs_write+0x2")], 4),
        ];
        let (out, _) = render(Format::Folded, &[snapshot(entries, 0)]);
        assert_eq!(out, "vfs_read 5\nvfs_write 4\n");
    }

    #[test]
    fn says_which_entries_do_not_fold() {
        let map = Message::Map(MapSnapshot {
            name: "@max".to_string(),
            entries: vec![MapEntry {
                key: comm(b"a"),
                value: Aggregate::Max(Value::Uint(4)),
            }],
            failed_updates: 0,
            evicted: false,
            divided_by: None,
        });
        let (out, status) = render(Format::Folded, &[map]);
        assert_eq!(out, "");
        assert!(status.contains("@max: 1 entries not printed"), "{status}");
    }

    #[test]
    fn reports_failed_updates_next_to_the_map() {
        let (out, _) = render(Format::Human, &[snapshot(vec![(comm(b"a"), 1)], 5)]);
        assert_eq!(
            out,
            "@[a]: 1\n@: 5 events were not counted because the map was full (raise --map-entries)\n\n"
        );
    }

    #[test]
    fn says_when_a_map_may_have_evicted_entries() {
        let mut started = started();
        if let Message::Started { maps, .. } = &mut started {
            maps[0].declared = true;
        }
        let mut evicted = snapshot(vec![(comm(b"a"), 1)], 5);
        if let Message::Map(snapshot) = &mut evicted {
            snapshot.evicted = true;
        }
        let (out, _) = render(Format::Human, &[started, evicted.clone()]);
        assert_eq!(
            out,
            "@[a]: 1\n\
             @: 5 events were not counted because the map was full (raise the size the script declares for it)\n\
             @: may have evicted entries to make room for others, so some keys may be missing or count too little (raise the size the script declares for it)\n\n"
        );
        let (out, _) = render(Format::Json, &[evicted]);
        assert!(out.contains(r#""may_have_evicted":true"#), "{out}");
        let (out, _) = render(Format::Json, &[snapshot(Vec::new(), 0)]);
        assert!(!out.contains("evicted"), "{out}");
    }

    #[test]
    fn separates_histograms_with_one_blank_line() {
        let hist = |name: &[u8], index, count| MapEntry {
            key: comm(name),
            value: Aggregate::Hist(vec![Bucket { index, count }]),
        };
        let map = Message::Map(MapSnapshot {
            name: "@us".to_string(),
            entries: vec![hist(b"a", 1, 2), hist(b"b", 2, 3)],
            failed_updates: 0,
            evicted: false,
            divided_by: None,
        });
        let (out, _) = render(Format::Human, &[map]);
        let bar = "@".repeat(40);
        assert_eq!(
            out,
            format!(
                "@us[a]:\n[0]                     2 |{bar}|\n\n\
                 @us[b]:\n[1]                     3 |{bar}|\n\n"
            )
        );
    }

    #[test]
    fn draws_histograms() {
        let buckets = [
            Bucket { index: 0, count: 1 },
            Bucket {
                index: 3,
                count: 80,
            },
            Bucket {
                index: 12,
                count: 3,
            },
        ];
        let text = histogram(&buckets, bucket_label);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 13, "{text}");
        assert_eq!(lines[0], format!("(..., 0)                1 |@{:39}|", ""));
        assert_eq!(lines[1], format!("[0]                     0 |{:40}|", ""));
        assert_eq!(
            lines[3],
            format!("[2, 4)                 80 |{}|", "@".repeat(40))
        );
        assert_eq!(
            lines[12],
            format!("[1K, 2K)                3 |@@{:38}|", "")
        );
        assert_eq!(bucket_label(65), "[8E, 16E)");
        assert_eq!(bucket_label(21), "[512K, 1M)");
        assert_eq!(histogram(&[], bucket_label), "");
    }

    #[test]
    fn labels_linear_buckets() {
        use crate::protocol::Linear;
        let linear = Linear {
            min: 0,
            max: 25,
            step: 10,
        };
        let labels: Vec<String> = (0..5).map(|i| range_label(linear.range(i))).collect();
        assert_eq!(
            labels,
            ["(..., 0)", "[0, 10)", "[10, 20)", "[20, 25)", "[25, ...)"]
        );
        let ones = Linear {
            min: -2,
            max: 1,
            step: 1,
        };
        assert_eq!(range_label(ones.range(1)), "[-2]");
        assert_eq!(ones.range(4), (Some(1), None));
    }

    #[test]
    fn labels_log_linear_buckets() {
        // Powers of 10 from 1 to 1000, 5 buckets in each.
        let log = LogLinear {
            factor: 10,
            low: 0,
            high: 2,
            steps: 5,
        };
        assert_eq!(
            log.bounds(),
            [
                1, 2, 4, 6, 8, 10, 20, 40, 60, 80, 100, 200, 400, 600, 800, 1000
            ]
        );
        let labels: Vec<String> = [0, 1, 5, 6, 15, 16]
            .into_iter()
            .map(|i| range_label(log.range(i)))
            .collect();
        assert_eq!(
            labels,
            [
                "(..., 1)",
                "[1]",
                "[8, 10)",
                "[10, 20)",
                "[800, 1000)",
                "[1000, ...)"
            ]
        );
        // The buckets here are a quarter of the next power wide, and the ones
        // below the power itself are left out. From 2 to 4 there are two
        // buckets 1 wide, and from 4 to 8 two buckets 2 wide.
        let narrow = LogLinear {
            factor: 2,
            low: 1,
            high: 2,
            steps: 4,
        };
        assert_eq!(narrow.bounds(), [2, 3, 4, 6, 8]);
        // Shapes that the checker refuses give no bounds, rather than
        // panicking.
        for (factor, steps) in [(1, 1), (10, 0), (10, 1000)] {
            let odd = LogLinear {
                factor,
                low: 0,
                high: 1,
                steps,
            };
            assert!(odd.bounds().len() <= 1, "{odd:?}");
        }
        let huge = LogLinear {
            factor: u64::MAX,
            low: 0,
            high: u32::MAX,
            steps: 1,
        };
        assert!(huge.bounds().len() <= 2);
    }

    #[test]
    fn caps_printed_entries_at_the_largest() {
        let entries = (0..MAX_PRINTED_ENTRIES as u64 + 5)
            .map(|n| (vec![Value::Uint(n)], n))
            .collect();
        let (out, _) = render(Format::Human, &[snapshot(entries, 0)]);
        let lines: Vec<_> = out.lines().collect();
        assert_eq!(lines[0], "@: 5 entries with smaller values not shown");
        assert_eq!(lines[1], "@[5]: 5");
        assert_eq!(lines[MAX_PRINTED_ENTRIES], "@[1004]: 1004");
    }

    #[test]
    fn escapes_traced_strings() {
        assert_eq!(escape(b"bash"), "bash");
        assert_eq!(escape(b"\x1b[31mred"), "\\x1b[31mred");
        assert_eq!(escape(b"a\\b\nc\td"), "a\\\\b\\nc\\td");
        assert_eq!(escape(b"\xff\xfeok"), "\\xff\\xfeok");
        assert_eq!(escape("é\u{202e}txt".as_bytes()), "é\\u{202e}txt");
        assert_eq!(escape("\u{85}".as_bytes()), "\\u{85}");
        let (out, _) = render(
            Format::Human,
            &[snapshot(vec![(comm(b"\x1b]0;pwn\x07"), 1)], 0)],
        );
        assert!(!out.contains('\u{1b}'), "{out:?}");
    }

    #[test]
    fn writes_one_json_object_per_line() {
        let (out, status) = render(
            Format::Json,
            &[
                started(),
                snapshot(vec![(comm(b"bash"), 12), (comm(b"\x1b\xff"), 340)], 2),
                finished(StopReason::TimeLimit),
            ],
        );
        assert_eq!(status, "");
        let lines: Vec<Json> = out
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(
            lines[0],
            json!({
                "schema": 1,
                "type": "started",
                "probes": ["tracepoint:raw_syscalls:sys_enter"],
                "maps": [{"name": "@", "key_types": ["string[16]"], "value": "count()", "kind": "percpuhash", "max_entries": 4096, "declared": false}],
                "formats": ["%s: %d\n"],
                "limits": {"duration_ms": 30000, "map_entries": 4096, "max_map_memory": 67108864, "max_events": 10000, "max_probes": 100},
                "estimated_map_memory": 2048,
                "excluded": [{ "pid": 42, "name": "scry" }],
                "only_pid": null,
            })
        );
        assert_eq!(
            lines[1],
            json!({
                "schema": 1,
                "type": "map",
                "name": "@",
                "entries": [
                    {"key": ["\u{1b}\u{fffd}"], "count": 340},
                    {"key": ["bash"], "count": 12},
                ],
                "failed_updates": 2,
            })
        );
        assert_eq!(
            lines[2],
            json!({"schema": 1, "type": "finished", "reason": "time_limit", "signal": null, "exit_code": null, "elapsed_ms": 4210, "lost_events": 0, "dropped_events": 0, "cut_loops": 0})
        );
        assert!(out.lines().all(|line| line.starts_with("{\"schema\":1,")));
        assert!(!out.contains('\u{1b}'), "JSON escapes control characters");
    }

    // serde_json leaves these as they are, but U+009B starts an escape code
    // on some terminals. The strings are still the same to a JSON parser.
    #[test]
    fn escapes_traced_strings_in_json() {
        let traced = "\x1b[2J\x7f\u{9b}2J\u{202e}é\\";
        let (out, _) = render(Format::Json, &[started(), printf(traced.as_bytes(), 1)]);
        let line = out.lines().last().unwrap();
        assert!(!line.chars().any(|c| c.is_control() || is_invisible(c)));
        assert!(line.contains(r"\u001b[2J\u007f\u009b2J\u202eé"), "{line}");
        let json: Json = serde_json::from_str(line).unwrap();
        assert_eq!(json["args"][0], traced);
    }

    #[test]
    fn reports_diagnostics_as_json() {
        let source = Source::new("-e", "BEGIN { }").unwrap();
        let diagnostic =
            Diagnostic::new(Code::UnsupportedProbe, Span::new(0, 5), "msg").with_note("a note");
        let (mut out, mut status) = (Vec::new(), Vec::new());
        Output::new(Format::Json, &mut out, &mut status)
            .diagnostic(&source, &diagnostic)
            .unwrap();
        let line: Json = serde_json::from_slice(&out).unwrap();
        assert_eq!(
            line,
            json!({
                "schema": 1,
                "type": "error",
                "code": "unsupported-probe",
                "message": "msg",
                "source": "-e",
                "line": 1,
                "column": 1,
                "notes": ["a note"],
            })
        );
    }

    #[test]
    fn says_which_of_several_hosts_output_is_from() {
        let map = |name: &str| MapMeta {
            name: name.to_string(),
            key_types: Vec::new(),
            value: "count()".to_string(),
            kind: "percpuhash".to_string(),
            max_entries: 1,
            declared: false,
        };
        let snapshot = Message::Map(MapSnapshot {
            name: "@a".to_string(),
            entries: vec![MapEntry {
                key: vec![Value::Str(b"sh".to_vec())],
                value: Aggregate::Count(3),
            }],
            failed_updates: 0,
            evicted: false,
            divided_by: None,
        });
        let render = |format, maps: Vec<MapMeta>| {
            let (mut out, mut status) = (Vec::new(), Vec::new());
            let mut output = Output::new(format, &mut out, &mut status).for_host("web;1");
            output.folded_roots = maps.len() > 1;
            output.message(&snapshot).unwrap();
            String::from_utf8(out).unwrap()
        };
        // The host is a single frame, whatever its name.
        assert_eq!(render(Format::Folded, vec![map("@a")]), "web:1;sh 3\n");
        assert_eq!(
            render(Format::Folded, vec![map("@a"), map("@b")]),
            "web:1;@a;sh 3\n"
        );
        let json: Json = serde_json::from_str(&render(Format::Json, Vec::new())).unwrap();
        assert_eq!(json["host"], "web;1");
        assert_eq!(json["type"], "map");
    }

    #[test]
    fn formats_durations() {
        assert_eq!(format_duration(Duration::from_secs(30)), "30s");
        assert_eq!(format_duration(Duration::from_secs(90)), "1m30s");
        assert_eq!(format_duration(Duration::from_secs(3600)), "1h");
        assert_eq!(format_duration(Duration::from_millis(1500)), "1500ms");
    }
}

#[cfg(test)]
mod props {
    use proptest::prelude::*;

    use super::{escape, escape_text, format_age, is_invisible};

    // Reverses `escape`, to show that it doesn't lose anything: two different
    // byte strings never print the same.
    fn unescape(text: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let mut chars = text.chars();
        while let Some(c) = chars.next() {
            if c != '\\' {
                out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
                continue;
            }
            match chars.next().expect("a lone backslash") {
                '\\' => out.push(b'\\'),
                'n' => out.push(b'\n'),
                't' => out.push(b'\t'),
                'r' => out.push(b'\r'),
                'x' => {
                    let hex: String = chars.by_ref().take(2).collect();
                    out.push(u8::from_str_radix(&hex, 16).unwrap());
                }
                'u' => {
                    assert_eq!(chars.next(), Some('{'));
                    let hex: String = chars.by_ref().take_while(|&c| c != '}').collect();
                    let c = char::from_u32(u32::from_str_radix(&hex, 16).unwrap()).unwrap();
                    out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
                }
                other => panic!("unknown escape \\{other}"),
            }
        }
        out
    }

    // Mostly text with the characters that need escaping mixed in, since
    // uniformly random bytes are rarely valid UTF-8.
    fn traced_bytes() -> impl Strategy<Value = Vec<u8>> {
        let piece = prop_oneof![
            any::<u8>().prop_map(|b| vec![b]),
            any::<char>().prop_map(|c| c.to_string().into_bytes()),
            prop::sample::select(vec![
                "\\",
                "\n",
                "\t",
                "\r",
                "\x1b[31m",
                "\u{7f}",
                "\u{85}",
                "\u{200b}",
                "\u{202e}",
                "\u{2066}",
                "\u{feff}",
                "é",
                "\u{1f600}",
            ])
            .prop_map(|s| s.as_bytes().to_vec()),
        ];
        prop::collection::vec(piece, 0..32).prop_map(|pieces| pieces.concat())
    }

    proptest! {
        #[test]
        fn escape_loses_nothing(bytes in traced_bytes()) {
            prop_assert_eq!(unescape(&escape(&bytes)), bytes);
        }

        #[test]
        fn escape_shows_nothing_that_moves_the_terminal(bytes in traced_bytes()) {
            let shown = escape(&bytes);
            prop_assert!(!shown.chars().any(|c| c.is_control() || is_invisible(c)), "{shown:?}");
        }

        #[test]
        fn escape_keeps_plain_text(text in "[^\\\\\\p{Cc}\u{200b}-\u{200f}\u{202a}-\u{202e}\u{2060}-\u{2069}\u{feff}]*") {
            prop_assert_eq!(escape(text.as_bytes()), text);
        }

        #[test]
        fn escape_text_keeps_only_newlines_and_tabs(bytes in traced_bytes()) {
            let text = String::from_utf8_lossy(&bytes);
            let shown = escape_text(&text);
            prop_assert!(
                !shown.chars().any(|c| (c.is_control() && c != '\n' && c != '\t') || is_invisible(c)),
                "{shown:?}"
            );
        }

        #[test]
        fn ages_use_the_right_unit(ns in any::<u64>()) {
            let age = format_age(ns);
            // Everything after the leading number: `ms` in `12.3ms`, `m30s`
            // in `2m30s`.
            let unit = age.trim_start_matches(|c: char| c.is_ascii_digit() || c == '.');
            let minutes = unit.starts_with('m') && unit.len() > 2;
            let expected_unit = match ns {
                0..1_000_000 => unit == "us",
                1_000_000..1_000_000_000 => unit == "ms",
                1_000_000_000..60_000_000_000 => unit == "s",
                _ => minutes && unit.ends_with('s'),
            };
            prop_assert!(expected_unit, "{} ns shows as {}", ns, age);
        }
    }
}
