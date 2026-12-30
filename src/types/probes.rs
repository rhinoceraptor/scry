//! Finds what each probe in a script attaches to, and what it can read.

use super::*;

/// Returns `script` with its arguments inserted into the names of probes, as
/// in `uprobe:$1:malloc`. Returns `None` if no probe uses an argument.
pub(super) fn with_params(
    script: &ast::Script,
    params: &[String],
) -> Result<Option<ast::Script>, Diagnostic> {
    let named = |probes: &[ast::Probe]| {
        probes
            .iter()
            .any(|p| p.parts.iter().any(|part| part.contains('$')))
    };
    if !script.probes.iter().any(|b| named(&b.probes))
        && !script
            .pairs
            .iter()
            .any(|p| named(&p.start.probes) || named(&p.end.probes))
    {
        return Ok(None);
    }
    let mut script = script.clone();
    let blocks = script.probes.iter_mut().map(|b| &mut b.probes);
    let pairs = script
        .pairs
        .iter_mut()
        .flat_map(|p| [&mut p.start.probes, &mut p.end.probes]);
    for probe in blocks.chain(pairs).flatten() {
        substitute(probe, params)?;
    }
    Ok(Some(script))
}

// Replaces each `$N` in `probe`. An argument can contain colons, as when `$1`
// is `sched:sched_switch`, but otherwise only the characters that are allowed
// in a probe.
fn substitute(probe: &mut ast::Probe, params: &[String]) -> Result<(), Diagnostic> {
    let spec = probe.parts.join(":");
    if !spec.contains('$') {
        return Ok(());
    }
    let mut out = String::new();
    let mut rest = spec.as_str();
    while let Some(at) = rest.find('$') {
        out.push_str(&rest[..at]);
        let digits = rest[at + 1..]
            .find(|c: char| !c.is_ascii_digit())
            .map_or(rest.len(), |n| at + 1 + n);
        let name = &rest[at + 1..digits];
        let text = param(params, name, probe.span)?;
        let fits = |c: u8| crate::syntax::lexer::is_probe_char(c) || c == b'/';
        if text.is_empty() || !text.bytes().all(fits) {
            return Err(Diagnostic::new(
                Code::InvalidProbe,
                probe.span,
                format!("`${name}` is {text:?}, which can't be part of a probe"),
            )
            .with_note(
                "a probe can hold letters, digits, `_`, `/`, `.`, `:`, `+`, `-`, `*` and `?`",
            ));
        }
        out.push_str(text);
        rest = &rest[digits..];
    }
    out.push_str(rest);
    let mut parts: Vec<String> = out.split(':').map(str::to_string).collect();
    // If the kind comes from an argument, it may be a short name. Short names
    // written in the script have already been replaced, except where they are
    // the name of a pair.
    if probe.parts[0].contains('$') {
        parts[0] = ast::probe_kind(&parts[0]).to_string();
    }
    probe.parts = parts;
    Ok(())
}

// Returns where a block runs. A `BEGIN`, `END` or `interval` probe by itself
// makes a userspace block. If it is mixed with other probes, the checker
// reports an error. The period of an interval is filled in later by
// `Checker::block`.
pub(super) fn block_kind(block: &ast::ProbeBlock) -> BlockKind {
    match block.probes[0].parts.as_slice() {
        [name] if name == "BEGIN" => BlockKind::Begin,
        [name] if name == "END" => BlockKind::End,
        [name, ..] if name == "interval" => BlockKind::Interval {
            period: Duration::ZERO,
        },
        _ => BlockKind::Probe,
    }
}

// Parses the period of `interval:s:N`, `interval:ms:N`, `interval:Ns` or
// `interval:Nms`.
pub(super) fn interval_period(probe: &ast::Probe) -> Result<Duration, Diagnostic> {
    let invalid = |message: String| {
        Diagnostic::new(Code::InvalidProbe, probe.span, message)
            .with_note("an interval looks like interval:s:1 or interval:100ms")
    };
    let (unit, count) = match probe.parts.as_slice() {
        [_, unit, count] => (unit.as_str(), count.as_str()),
        [_, spec] => {
            let digits = spec
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(spec.len());
            (&spec[digits..], &spec[..digits])
        }
        _ => {
            return Err(invalid(format!(
                "`{}` isn't a valid interval",
                probe.parts.join(":")
            )));
        }
    };
    let count: u64 = count
        .parse()
        .map_err(|_| invalid(format!("`{count}` isn't a whole number")))?;
    let period = match unit {
        "s" => Duration::from_secs(count),
        "ms" => Duration::from_millis(count),
        _ => {
            return Err(invalid(format!(
                "unknown interval unit `{unit}`, expected `s` or `ms`"
            )));
        }
    };
    if !(MIN_INTERVAL..=MAX_INTERVAL).contains(&period) {
        return Err(invalid(format!(
            "an interval must be between {}ms and {}h",
            MIN_INTERVAL.as_millis(),
            MAX_INTERVAL.as_secs() / 3600
        )));
    }
    Ok(period)
}

// Parses the rate of `profile:hz:N`, `profile:s:N`, `profile:ms:N` or
// `profile:us:N`, which can also be written as `profile:99hz` or
// `profile:10ms`.
pub(super) fn profile_rate(probe: &ast::Probe) -> Result<ProfileRate, Diagnostic> {
    let invalid = |message: String| {
        Diagnostic::new(Code::InvalidProbe, probe.span, message)
            .with_note("a profile probe looks like profile:hz:99 or profile:ms:10")
    };
    let (unit, count) = match probe.parts.as_slice() {
        [_, unit, count] => (unit.as_str(), count.as_str()),
        [_, spec] => {
            let digits = spec
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(spec.len());
            (&spec[digits..], &spec[..digits])
        }
        _ => {
            return Err(invalid(format!(
                "`{}` isn't a valid profile probe",
                probe.parts.join(":")
            )));
        }
    };
    let count: u64 = count
        .parse()
        .map_err(|_| invalid(format!("`{count}` isn't a whole number")))?;
    let nanos = match unit {
        "hz" => {
            if !(1..=MAX_PROFILE_HZ).contains(&count) {
                return Err(invalid(format!(
                    "a profile probe can fire 1 to {MAX_PROFILE_HZ} times a second on each CPU"
                )));
            }
            return Ok(ProfileRate::Hz(count));
        }
        "s" => count.checked_mul(1_000_000_000),
        "ms" => count.checked_mul(1_000_000),
        "us" => count.checked_mul(1000),
        _ => {
            return Err(invalid(format!(
                "unknown profile unit `{unit}`, expected `hz`, `s`, `ms` or `us`"
            )));
        }
    };
    let min = 1_000_000_000 / MAX_PROFILE_HZ;
    match nanos {
        Some(nanos) if (min..=3_600_000_000_000).contains(&nanos) => Ok(ProfileRate::Period(nanos)),
        _ => Err(invalid(format!(
            "a profile probe's period must be between {}ms and 1h",
            min / 1_000_000
        ))),
    }
}

// Splits `FUNCTION+OFFSET` into the function and the offset, which is 0 if
// there is none.
fn split_offset<'a>(probe: &ast::Probe, name: &'a str) -> Result<(&'a str, u64), Diagnostic> {
    let Some((function, offset)) = name.split_once('+') else {
        return Ok((name, 0));
    };
    let parsed = parse_offset(offset).ok_or_else(|| {
        Diagnostic::new(
            Code::InvalidProbe,
            probe.span,
            format!("`{offset}` isn't an offset into a function"),
        )
        .with_note("an offset is a number of bytes, as in `vfs_read+0x1f` or `vfs_read+31`")
    })?;
    let refused = |message: String| Diagnostic::new(Code::InvalidProbe, probe.span, message);
    if function.contains(['*', '?']) {
        return Err(refused(
            "an offset needs one function, not a wildcard".to_string(),
        ));
    }
    let kind = &probe.parts[0];
    if !matches!(kind.as_str(), "kprobe" | "uprobe") {
        return Err(refused(format!("a {kind} can't have an offset"))
            .with_note("only kprobe and uprobe can attach inside a function"));
    }
    Ok((function, parsed))
}

// Parses a number of bytes, which is decimal, or hex with `0x`.
fn parse_offset(text: &str) -> Option<u64> {
    let (digits, radix) = match text.strip_prefix("0x") {
        Some(digits) => (digits, 16),
        None => (text, 10),
    };
    // `from_str_radix` would also accept a sign.
    if digits.starts_with(['+', '-']) {
        return None;
    }
    u64::from_str_radix(digits, radix).ok()
}

// The reason why there are no arguments inside a function.
const NO_ARGS_INSIDE: &str = "past a function's start, the registers that held its arguments may hold something else by then; `reg()` reads them as they are";

impl Checker<'_> {
    // Adds the tracepoints for `probe` to `attach`: a single one, or every
    // match of a wildcard. A tracepoint that is already in the list isn't
    // added again, because every event would then be counted twice.
    pub(super) fn probe(
        &mut self,
        probe: &ast::Probe,
        attach: &mut Vec<AttachPoint>,
    ) -> Result<(), Diagnostic> {
        // The lexer only allows ASCII letters, digits and a few symbols in a
        // probe, so it is safe to quote in messages.
        let spec = probe.parts.join(":");
        let kind = probe.parts[0].as_str();
        if kind == "BEGIN" || kind == "END" || kind == "interval" {
            return Err(Diagnostic::new(
                Code::InvalidProbe,
                probe.span,
                format!("`{kind}` must be the only probe in its block"),
            ));
        }
        if let Some(function_probe) = FunctionProbe::from_name(kind) {
            return self.kprobe(probe, function_probe, attach);
        }
        if kind == "profile" {
            let point = AttachPoint::Profile {
                rate: profile_rate(probe)?,
                span: probe.span,
            };
            self.sampling_point(point, attach);
            return Ok(());
        }
        if let Some(kind) = EventKind::from_name(kind) {
            let (event, period) = events::parse(kind, probe)?;
            let point = AttachPoint::Event {
                kind,
                event,
                period,
                span: probe.span,
            };
            self.sampling_point(point, attach);
            return Ok(());
        }
        if kind == "rawtracepoint" {
            return self.raw_tracepoint(probe, attach);
        }
        if kind == "iter" {
            return self.iterator(probe, attach);
        }
        if kind == "uprobe" || kind == "uretprobe" {
            return self.uprobe(probe, kind == "uretprobe", attach);
        }
        if kind == "usdt" {
            return self.usdt(probe, attach);
        }
        if kind != "tracepoint" {
            let message = format!("unknown probe type `{kind}`");
            return Err(Diagnostic::new(Code::InvalidProbe, probe.span, message)
                .with_note(
                    "this version supports tracepoint, rawtracepoint, kprobe, kretprobe, fentry, fexit, uprobe, uretprobe, usdt, profile, software, hardware, iter, interval, BEGIN and END probes",
                ));
        }

        let [_, category, name] = probe.parts.as_slice() else {
            return Err(Diagnostic::new(
                Code::InvalidProbe,
                probe.span,
                format!("`{spec}` isn't a valid tracepoint"),
            )
            .with_note("a tracepoint looks like tracepoint:CATEGORY:NAME"));
        };
        if category.contains(['*', '?']) || name.contains(['*', '?']) {
            let all = self.target.tracepoints().map_err(|reason| {
                Diagnostic::new(
                    Code::ProbeUnverified,
                    probe.span,
                    format!("can't list the tracepoints to match `{spec}`: {reason}"),
                )
            })?;
            let pattern = Pattern::new(&format!("{category}:{name}"));
            let matches: Vec<_> = all
                .into_iter()
                .filter(|(c, n)| pattern.matches(c, n))
                .collect();
            if matches.is_empty() {
                return Err(Diagnostic::new(
                    Code::ProbeNotFound,
                    probe.span,
                    format!("no tracepoint on this host matches `{spec}`"),
                )
                .with_note("`scry probes` lists them"));
            }
            for (category, name) in matches {
                let lookup = self.target.tracepoint(&category, &name);
                self.tracepoint(&category, &name, lookup, probe.span, attach);
            }
            return Ok(());
        }
        for part in [category, name] {
            if !is_tracefs_name(part) {
                return Err(Diagnostic::new(
                    Code::InvalidProbe,
                    probe.span,
                    format!("`{spec}` isn't a valid tracepoint"),
                )
                .with_note("tracepoint names only use letters, digits and `_`"));
            }
        }

        let lookup = self.target.tracepoint(category, name);
        if lookup == Lookup::Missing {
            return Err(Diagnostic::new(
                Code::ProbeNotFound,
                probe.span,
                format!("tracepoint `{category}:{name}` doesn't exist on this host"),
            ));
        }
        self.tracepoint(category, name, lookup, probe.span, attach);
        Ok(())
    }

    // Adds the iterator for `probe`.
    fn iterator(
        &mut self,
        probe: &ast::Probe,
        attach: &mut Vec<AttachPoint>,
    ) -> Result<(), Diagnostic> {
        let spec = probe.parts.join(":");
        let iterator = match probe.parts.as_slice() {
            [_, name] => IteratorKind::from_name(name),
            _ => None,
        };
        let Some(iterator) = iterator else {
            return Err(Diagnostic::new(
                Code::InvalidProbe,
                probe.span,
                format!("`{spec}` isn't an iterator"),
            )
            .with_note("the iterators are iter:task, iter:task_file and iter:task_vma"));
        };
        let btf = self.target.btf().map_err(|reason| {
            Diagnostic::new(
                Code::ProbeUnverified,
                probe.span,
                format!("can't read the types `{spec}` needs: {reason}"),
            )
        })?;
        let Some(context) = iterator.context(btf) else {
            return Err(Diagnostic::new(
                Code::ProbeNotFound,
                probe.span,
                format!(
                    "this kernel doesn't have `{spec}`, which needs Linux {} or later",
                    iterator.since()
                ),
            ));
        };
        let point = AttachPoint::Iter {
            iterator,
            object: context.object,
            task: context.task,
            tgid: context.tgid,
            span: probe.span,
        };
        if attach.iter().any(|a| a.name() == point.name()) {
            return Ok(());
        }
        self.probes.push(ProbeArgs {
            what: format!("iterator `{}`", iterator.name()),
            label: point.name(),
            kind: ProbeKind::Iter,
            user_memory: false,
            registers: false,
            binary: None,
            fields: Ok(context.fields),
            retval: Err("iterators have no return value".to_string()),
            module: None,
        });
        attach.push(point);
        Ok(())
    }

    // Adds the raw tracepoints for `probe`: a single one, or every match of a
    // wildcard. They come from the kernel's types rather than tracefs, so they
    // have no category.
    fn raw_tracepoint(
        &mut self,
        probe: &ast::Probe,
        attach: &mut Vec<AttachPoint>,
    ) -> Result<(), Diagnostic> {
        let spec = probe.parts.join(":");
        let invalid = |note: &str| {
            Diagnostic::new(
                Code::InvalidProbe,
                probe.span,
                format!("`{spec}` isn't a valid raw tracepoint"),
            )
            .with_note(note.to_string())
        };
        let [_, name] = probe.parts.as_slice() else {
            return Err(invalid(
                "a raw tracepoint is a name without a category, as in rawtracepoint:sched_switch",
            ));
        };
        let unreadable = |reason: String| {
            Diagnostic::new(
                Code::ProbeUnverified,
                probe.span,
                format!("can't read the types `{spec}` needs: {reason}"),
            )
        };
        let names = if name.contains(['*', '?']) {
            let all = self.target.raw_tracepoints().map_err(unreadable)?;
            all.into_iter()
                .map(|(found, _)| found)
                .filter(|found| pattern::glob(name, found))
                .collect()
        } else if is_tracefs_name(name) {
            vec![name.clone()]
        } else {
            return Err(invalid("tracepoint names only use letters, digits and `_`"));
        };
        let mut found = false;
        for name in names {
            let types = self.target.raw_tracepoint_btf(&name).map_err(unreadable)?;
            let Some((btf, module)) = types else {
                continue;
            };
            found = true;
            let point = AttachPoint::RawTracepoint {
                name,
                module: module.clone(),
                span: probe.span,
            };
            let AttachPoint::RawTracepoint { name, .. } = &point else {
                unreachable!("made above");
            };
            if attach.iter().any(|a| a.name() == point.name()) {
                continue;
            }
            self.probes.push(ProbeArgs {
                what: format!("raw tracepoint `{name}`"),
                label: point.name(),
                kind: ProbeKind::Other,
                user_memory: false,
                registers: false,
                binary: None,
                fields: btf
                    .raw_tracepoint(name)
                    .map(|sig| raw_tracepoint_fields(btf, &sig))
                    .ok_or_else(|| format!("its BTF doesn't describe `{name}`")),
                retval: Err("tracepoints have no return value".to_string()),
                module,
            });
            attach.push(point);
        }
        if !found {
            let missing = Diagnostic::new(
                Code::ProbeNotFound,
                probe.span,
                if name.contains(['*', '?']) {
                    format!("no tracepoint on this host matches `{spec}`")
                } else {
                    format!("tracepoint `{name}` doesn't exist on this host")
                },
            );
            return Err(missing.with_note("`scry probes 'rawtracepoint:*'` lists them"));
        }
        Ok(())
    }

    // Adds a probe that samples whatever is running, unless it is already in
    // the list.
    fn sampling_point(&mut self, point: AttachPoint, attach: &mut Vec<AttachPoint>) {
        if attach.iter().any(|a| a.name() == point.name()) {
            return;
        }
        let kind = point.kind();
        self.probes.push(ProbeArgs {
            what: format!("`{}`", point.name()),
            label: point.name(),
            kind: ProbeKind::Other,
            user_memory: false,
            registers: false,
            binary: None,
            fields: Err(format!(
                "{kind} probes sample whatever is running, so they have no arguments"
            )),
            retval: Err(format!("{kind} probes have no `retval`")),
            module: None,
        });
        attach.push(point);
    }

    // Adds a tracepoint, given the result of looking it up, and its arguments
    // for `args`.
    pub(super) fn tracepoint(
        &mut self,
        category: &str,
        name: &str,
        lookup: Lookup,
        span: Span,
        attach: &mut Vec<AttachPoint>,
    ) {
        let duplicate = attach.iter().any(|a| {
            matches!(a, AttachPoint::Tracepoint { category: c, name: n, .. }
                if (c.as_str(), n.as_str()) == (category, name))
        });
        if duplicate {
            return;
        }
        let fields = match lookup {
            Lookup::Found(format) => Ok(parse_format(&format, category)),
            // A wildcard only matches tracepoints that were listed, so this
            // only happens if the tracepoint has been removed since then.
            Lookup::Missing => Err("it doesn't exist".to_string()),
            Lookup::Unknown(reason) => {
                self.warnings.push(Diagnostic::warning(
                    Code::ProbeUnverified,
                    span,
                    format!("couldn't check that tracepoint `{category}:{name}` exists: {reason}"),
                ));
                Err(reason)
            }
        };
        self.probes.push(ProbeArgs {
            what: format!("tracepoint `{category}:{name}`"),
            label: format!("{category}:{name}"),
            kind: ProbeKind::Other,
            user_memory: category == "syscalls",
            registers: false,
            binary: None,
            fields,
            retval: Err("tracepoints have no return value".to_string()),
            module: None,
        });
        attach.push(AttachPoint::Tracepoint {
            category: category.to_string(),
            name: name.to_string(),
            span,
        });
    }

    // Adds the kernel functions for `probe`: a single one, or every match of a
    // wildcard.
    pub(super) fn kprobe(
        &mut self,
        probe: &ast::Probe,
        ret: FunctionProbe,
        attach: &mut Vec<AttachPoint>,
    ) -> Result<(), Diagnostic> {
        if ret.one_function_per_program()
            && let [_, bpf, rest @ ..] = probe.parts.as_slice()
            && bpf == target::BPF
            && !rest.is_empty()
        {
            return self.bpf_program(probe, rest, ret == FunctionProbe::Fexit, attach);
        }
        let spec = probe.parts.join(":");
        let kind = &probe.parts[0];
        let (module, function) = match probe.parts.as_slice() {
            [_, function] => (None, function),
            [_, module, function] => (Some(module.as_str()), function),
            _ => {
                return Err(Diagnostic::new(
                    Code::InvalidProbe,
                    probe.span,
                    format!("`{spec}` isn't a valid {kind}"),
                )
                .with_note(format!(
                    "a {kind} looks like {kind}:FUNCTION or {kind}:MODULE:FUNCTION"
                )));
            }
        };
        if let Some(module) = module
            && !target::is_module_name(module)
        {
            return Err(Diagnostic::new(
                Code::InvalidProbe,
                probe.span,
                format!("`{module}` isn't a kernel module's name"),
            )
            .with_note(
                "module names only use letters, digits, `_` and `-`; the function can have wildcards, but not the module",
            ));
        }
        let (function, into) = split_offset(probe, function)?;
        if function.contains(['*', '?']) {
            let all = match module {
                Some(module) => self.target.functions_in(module),
                None => self.target.kernel_functions(),
            }
            .map_err(|reason| {
                Diagnostic::new(
                    Code::ProbeUnverified,
                    probe.span,
                    format!("can't list the kernel functions to match `{spec}`: {reason}"),
                )
            })?;
            let matches: Vec<String> = all
                .into_iter()
                .filter(|name| pattern::glob(function, name))
                .collect();
            if matches.is_empty() {
                return Err(Diagnostic::new(
                    Code::ProbeNotFound,
                    probe.span,
                    format!("no kernel function on this host matches `{spec}`"),
                ));
            }
            for name in matches {
                self.kernel_function(module, &name, 0, ret, probe.span, attach)?;
            }
            return Ok(());
        }
        if !function
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
        {
            return Err(Diagnostic::new(
                Code::InvalidProbe,
                probe.span,
                format!("`{spec}` isn't a valid {kind}"),
            )
            .with_note("function names only use letters, digits, `_` and `.`"));
        }
        if let Some(module) = module {
            self.check_module(module, function, probe.span)?;
        } else if let Ok(btf) = self.target.btf()
            && btf.function(function).is_none()
            && self.target.function_module(function).is_none()
        {
            return Err(Diagnostic::new(
                Code::ProbeNotFound,
                probe.span,
                format!("kernel function `{function}` doesn't exist on this host"),
            )
            .with_note(
                "its BTF lists every function that can be traced; `scry probes` searches them",
            ));
        }
        if into != 0 {
            self.check_offset(module, function, into, probe.span)?;
        }
        self.kernel_function(module, function, into, ret, probe.span, attach)
    }

    // Checks that `into` is inside the function. When the probe is attached,
    // the kernel checks whether an instruction starts there.
    fn check_offset(
        &mut self,
        module: Option<&str>,
        function: &str,
        into: u64,
        span: Span,
    ) -> Result<(), Diagnostic> {
        if let Some(size) = crate::arch::INSTRUCTION_SIZE
            && !into.is_multiple_of(size)
        {
            return Err(Diagnostic::new(
                Code::InvalidProbe,
                span,
                format!(
                    "no instruction starts at `{function}+{into:#x}`, which isn't a multiple of {size}"
                ),
            ));
        }
        let module = module.filter(|m| *m != target::KERNEL);
        match self.target.kernel_function_size(module, function) {
            Ok(size) if into < size => Ok(()),
            Ok(size) => Err(Diagnostic::new(
                Code::InvalidProbe,
                span,
                format!("`{function}` is {size:#x} bytes long, so {into:#x} is past its end"),
            )),
            Err(reason) => {
                self.warnings.push(Diagnostic::warning(
                    Code::ProbeUnverified,
                    span,
                    format!("couldn't check that {into:#x} is inside `{function}`: {reason}"),
                ));
                Ok(())
            }
        }
    }

    // Checks that `function` is in `module`, or in the kernel itself. Either
    // ftrace lists it there, or it is in the module's BTF, which can be read
    // without root.
    fn check_module(&mut self, module: &str, function: &str, span: Span) -> Result<(), Diagnostic> {
        let btf = match module {
            target::KERNEL => self.target.btf(),
            _ => self.target.module_btf(module),
        };
        if btf.is_ok_and(|btf| btf.function(function).is_some()) {
            return Ok(());
        }
        let functions = match self.target.functions_in(module) {
            Ok(functions) => functions,
            Err(reason) => {
                self.warnings.push(Diagnostic::warning(
                    Code::ProbeUnverified,
                    span,
                    format!("couldn't check that `{module}` has a function `{function}`: {reason}"),
                ));
                return Ok(());
            }
        };
        if functions.iter().any(|name| name == function) {
            return Ok(());
        }
        let missing = Diagnostic::new(
            Code::ProbeNotFound,
            span,
            if module == target::KERNEL {
                format!("the kernel itself has no function `{function}`")
            } else if functions.is_empty() {
                format!("kernel module `{module}` isn't loaded, or has no functions to trace")
            } else {
                format!("kernel module `{module}` has no function `{function}` that can be traced")
            },
        );
        Err(match self.target.function_module(function) {
            Some(other) => missing.with_note(format!("module `{other}` has one")),
            None if self
                .target
                .btf()
                .is_ok_and(|btf| btf.function(function).is_some()) =>
            {
                missing.with_note(format!(
                    "the kernel itself has one: `{}:{function}`",
                    target::KERNEL
                ))
            }
            None => missing,
        })
    }

    // Returns the files for the file part of a user probe, with their symbols.
    // This is a single file, or every ELF file that matches an absolute path
    // with wildcards.
    fn user_files(
        &self,
        probe: &ast::Probe,
        binary: &str,
        what: &str,
    ) -> Result<Vec<(String, crate::symbols::SymbolTable)>, Diagnostic> {
        let not_found = |reason: String| {
            Diagnostic::new(
                Code::ProbeNotFound,
                probe.span,
                format!("can't use `{binary}` for {what}: {reason}"),
            )
        };
        let names: Vec<String> = if binary.contains(['*', '?']) {
            let paths = self.target.user_binaries(binary).map_err(not_found)?;
            let mut names = Vec::new();
            for path in paths {
                let Some(name) = path.to_str() else {
                    return Err(not_found(format!(
                        "{} matches, and a file's path must be UTF-8",
                        path.display()
                    )));
                };
                names.push(name.to_string());
            }
            names
        } else {
            vec![binary.to_string()]
        };
        let mut files = Vec::new();
        for name in names {
            let (path, table) = self.target.user_functions(&name).map_err(not_found)?;
            let Some(path) = path.to_str().map(str::to_string) else {
                return Err(Diagnostic::new(
                    Code::InvalidProbe,
                    probe.span,
                    "the file's path must be UTF-8",
                ));
            };
            files.push((path, table));
        }
        Ok(files)
    }

    // Adds `uprobe:BINARY:SYMBOL` or `uretprobe:BINARY:SYMBOL`, where SYMBOL
    // can have wildcards. User programs have no BTF, so the arguments are the
    // registers that they are passed in, as 64-bit values.
    pub(super) fn uprobe(
        &mut self,
        probe: &ast::Probe,
        ret: bool,
        attach: &mut Vec<AttachPoint>,
    ) -> Result<(), Diagnostic> {
        let spec = probe.parts.join(":");
        let kind = &probe.parts[0];
        let invalid = |note: &str| {
            Diagnostic::new(
                Code::InvalidProbe,
                probe.span,
                format!("`{spec}` isn't a valid {kind}"),
            )
            .with_note(note.to_string())
        };
        let [_, binary, symbol] = probe.parts.as_slice() else {
            return Err(invalid(&format!(
                "a {kind} looks like {kind}:/bin/bash:readline or {kind}:libc:malloc"
            )));
        };
        if let Some(hex) = symbol.strip_prefix("0x")
            && let Ok(address) = u64::from_str_radix(hex, 16)
        {
            return self.user_address_probe(probe, binary, address, ret, attach);
        }
        let (symbol, into) = split_offset(probe, symbol)?;
        if symbol.is_empty()
            || !symbol
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'$' | b'*' | b'?'))
        {
            return Err(invalid(
                "symbol names only use letters, digits, `_`, `.` and `$`",
            ));
        }
        let files = self.user_files(probe, binary, &format!("{kind} `{spec}`"))?;
        let mut matches: Vec<(
            &str,
            &crate::symbols::SymbolTable,
            &crate::symbols::Function,
        )> = Vec::new();
        for (path, table) in &files {
            if symbol.contains(['*', '?']) {
                matches.extend(
                    table
                        .functions()
                        .iter()
                        .filter(|f| pattern::glob(symbol, &f.name))
                        .map(|f| (path.as_str(), table, f)),
                );
            } else if let Some(f) = table.function(symbol) {
                matches.push((path, table, f));
            }
        }
        if matches.is_empty() {
            let message = match files.as_slice() {
                [(path, _)] => format!("{path} has no function matching `{symbol}`"),
                _ => format!(
                    "none of the {} files matching `{binary}` has a function matching `{symbol}`",
                    files.len()
                ),
            };
            return Err(Diagnostic::new(Code::ProbeNotFound, probe.span, message)
            .with_note("its symbol table may have been stripped; `scry probes 'uprobe:PATH:*'` lists what it has"));
        }
        for (path, table, function) in matches {
            let address = function.address.saturating_add(into);
            if into != 0 {
                if let Some(size) = table.extent(function)
                    && into >= size
                {
                    return Err(Diagnostic::new(
                        Code::InvalidProbe,
                        probe.span,
                        format!(
                            "`{symbol}` in {path} is {size:#x} bytes long, so {into:#x} is past its end"
                        ),
                    ));
                }
                self.check_instruction(path, table, address, probe.span)?;
            }
            let Some(offset) = table.file_offset(address) else {
                return Err(Diagnostic::new(
                    Code::ProbeNotFound,
                    probe.span,
                    format!(
                        "`{}` in {path} isn't in a part of the file that is loaded",
                        function.name
                    ),
                ));
            };
            let point = AttachPoint::User {
                binary: path.to_string(),
                symbol: function.name.clone(),
                into,
                address: None,
                offset,
                ret,
                span: probe.span,
            };
            let what = format!("{kind} `{}`", with_offset(&function.name, into));
            self.user_point(point, path, what, attach);
        }
        Ok(())
    }

    // Adds `uprobe:BINARY:0xADDRESS`. The address is the one in the file, as
    // shown by `objdump` and `nm`, rather than one in a running process.
    fn user_address_probe(
        &mut self,
        probe: &ast::Probe,
        binary: &str,
        address: u64,
        ret: bool,
        attach: &mut Vec<AttachPoint>,
    ) -> Result<(), Diagnostic> {
        let refused = |message: String| Diagnostic::new(Code::InvalidProbe, probe.span, message);
        if ret {
            return Err(refused(
                "a uretprobe needs a function, not an address".to_string(),
            ));
        }
        let spec = probe.parts.join(":");
        let files = self.user_files(probe, binary, &format!("`{spec}`"))?;
        let [(path, table)] = files.as_slice() else {
            return Err(refused(format!(
                "`{binary}` matches {} files, and an address needs one",
                files.len()
            )));
        };
        self.check_instruction(path, table, address, probe.span)?;
        let Some(offset) = table.file_offset(address) else {
            return Err(refused(format!(
                "{address:#x} isn't in a part of {path} that is loaded"
            )));
        };
        let (symbol, into) = match table.function_at(address) {
            Some(function) => (function.name.clone(), address - function.address),
            None => (format!("{address:#x}"), 0),
        };
        let point = AttachPoint::User {
            binary: path.clone(),
            symbol,
            into,
            address: Some(address),
            offset,
            ret,
            span: probe.span,
        };
        self.user_point(point, path, format!("uprobe `{address:#x}`"), attach);
        Ok(())
    }

    fn check_instruction(
        &self,
        path: &str,
        table: &crate::symbols::SymbolTable,
        address: u64,
        span: Span,
    ) -> Result<(), Diagnostic> {
        self.target
            .check_instruction(std::path::Path::new(path), table, address)
            .map_err(|reason| {
                Diagnostic::new(
                    Code::InvalidProbe,
                    span,
                    format!("can't attach inside {path}: {reason}"),
                )
                .with_note(
                    "a probe in the middle of an instruction would break the program; `objdump -d` shows where they start",
                )
            })
    }

    // Adds a place in a program or library, unless it is already in the list.
    fn user_point(
        &mut self,
        point: AttachPoint,
        path: &str,
        what: String,
        attach: &mut Vec<AttachPoint>,
    ) {
        let AttachPoint::User {
            into, address, ret, ..
        } = point
        else {
            unreachable!("a user probe");
        };
        // Adding the same probe twice would count every event twice.
        if attach.iter().any(|a| a.name() == point.name()) {
            return;
        }
        let (mut fields, retval) = user_fields(ret);
        if into != 0 || address.is_some() {
            fields = Err(NO_ARGS_INSIDE.to_string());
        }
        self.probes.push(ProbeArgs {
            what,
            label: point.name(),
            kind: ProbeKind::Other,
            user_memory: true,
            registers: true,
            binary: Some(path.to_string()),
            fields,
            retval,
            module: None,
        });
        attach.push(point);
    }

    // Adds `usdt:BINARY:PROVIDER:NAME`, or `usdt:BINARY:NAME` for any
    // provider. The provider and the name can have wildcards. Each site of a
    // probe is attached separately, because its arguments are in different
    // places.
    pub(super) fn usdt(
        &mut self,
        probe: &ast::Probe,
        attach: &mut Vec<AttachPoint>,
    ) -> Result<(), Diagnostic> {
        let spec = probe.parts.join(":");
        let (binary, provider, name) = match probe.parts.as_slice() {
            [_, binary, provider, name] => (binary, provider.as_str(), name),
            [_, binary, name] => (binary, "*", name),
            _ => {
                return Err(Diagnostic::new(
                    Code::InvalidProbe,
                    probe.span,
                    format!("`{spec}` isn't a valid usdt probe"),
                )
                .with_note(
                    "a usdt probe looks like usdt:/usr/bin/python3:python:function__entry",
                ));
            }
        };
        let files = self.user_files(probe, binary, &format!("`{spec}`"))?;
        let matches: Vec<(&str, &crate::symbols::SymbolTable, &crate::usdt::Probe)> = files
            .iter()
            .flat_map(|(path, table)| {
                table
                    .usdt()
                    .iter()
                    .filter(|p| {
                        pattern::glob(provider, &p.provider) && pattern::glob(name, &p.name)
                    })
                    .map(move |p| (path.as_str(), table, p))
            })
            .collect();
        if matches.is_empty() {
            let message = match files.as_slice() {
                [(path, _)] => format!("{path} has no USDT probe matching `{provider}:{name}`"),
                _ => format!(
                    "none of the {} files matching `{binary}` has a USDT probe matching `{provider}:{name}`",
                    files.len()
                ),
            };
            return Err(
                Diagnostic::new(Code::ProbeNotFound, probe.span, message).with_note(format!(
                    "`scry probes 'usdt:{binary}'` lists the probes it has"
                )),
            );
        }
        let mut guarded = Vec::new();
        let mut guarded_files = Vec::new();
        for (path, table, site) in matches {
            // The code of a guarded probe only runs while a counter in the
            // process is above zero. The kernel raises the counter while we
            // are attached.
            let semaphore = if site.semaphore == 0 {
                None
            } else {
                let Some(offset) = table.file_offset(site.semaphore) else {
                    return Err(Diagnostic::new(
                        Code::ProbeNotFound,
                        probe.span,
                        format!(
                            "the semaphore of `{}:{}` in {path} isn't in a part of the file that is loaded",
                            site.provider, site.name
                        ),
                    ));
                };
                // The kernel takes this offset in 32 bits.
                if offset > u64::from(u32::MAX) {
                    return Err(unsupported(
                        probe.span,
                        format!(
                            "the semaphore of `{}:{}` in {path} is past 4 GiB in the file",
                            site.provider, site.name
                        ),
                    ));
                }
                Some(offset)
            };
            let Some(offset) = table.file_offset(site.address) else {
                return Err(Diagnostic::new(
                    Code::ProbeNotFound,
                    probe.span,
                    format!(
                        "`{}:{}` in {path} isn't in a part of the file that is loaded",
                        site.provider, site.name
                    ),
                ));
            };
            let point = AttachPoint::Usdt {
                binary: path.to_string(),
                provider: site.provider.clone(),
                name: site.name.clone(),
                offset,
                semaphore,
                span: probe.span,
            };
            if attach.contains(&point) {
                continue;
            }
            if semaphore.is_some() {
                guarded.push(format!("{}:{}", site.provider, site.name));
                guarded_files.push(path);
            }
            self.probes.push(ProbeArgs {
                what: format!("usdt `{}:{}`", site.provider, site.name),
                label: point.name(),
                kind: ProbeKind::Other,
                user_memory: true,
                registers: true,
                binary: Some(path.to_string()),
                fields: Ok(site
                    .args
                    .iter()
                    .enumerate()
                    .map(|(i, arg)| usdt_field(i, arg))
                    .collect()),
                retval: Err("USDT probes have no `retval`".to_string()),
                module: None,
            });
            attach.push(point);
        }
        if !guarded.is_empty() {
            guarded.sort();
            guarded.dedup();
            guarded_files.sort();
            guarded_files.dedup();
            let path = match guarded_files.as_slice() {
                [one] => one.to_string(),
                many => format!("{} files", many.len()),
            };
            let which = match guarded.as_slice() {
                [one] => format!("`{one}` is"),
                many => format!("{} of these probes are", many.len()),
            };
            self.warnings.push(
                Diagnostic::warning(
                    Code::UsdtSemaphore,
                    probe.span,
                    format!("{which} guarded by a semaphore in {path}: while traced, the kernel raises it in every process using the file"),
                )
                .with_note("the process then runs the code that prepares the probe's arguments, which it skips otherwise; the kernel lowers the semaphore again when the probe detaches"),
            );
        }
        Ok(())
    }

    // Adds `fentry:bpf:NAME` or `fentry:bpf:ID:NAME`, where `rest` has the
    // parts after `bpf`. This adds every function that matches the name in the
    // loaded BPF programs, or only in the one with that ID.
    fn bpf_program(
        &mut self,
        probe: &ast::Probe,
        rest: &[String],
        ret: bool,
        attach: &mut Vec<AttachPoint>,
    ) -> Result<(), Diagnostic> {
        let spec = probe.parts.join(":");
        let kind = &probe.parts[0];
        let invalid = || {
            Diagnostic::new(
                Code::InvalidProbe,
                probe.span,
                format!("`{spec}` isn't a valid {kind} of a BPF program"),
            )
            .with_note(format!(
                "it looks like {kind}:bpf:NAME or {kind}:bpf:PROGRAM_ID:NAME"
            ))
        };
        let (program, name) = match rest {
            [name] => (None, name),
            [id, name] => (Some(id.parse::<u32>().map_err(|_| invalid())?), name),
            _ => return Err(invalid()),
        };
        // The probe needs the ID of the program, so there is nothing we can do
        // if programs can't be listed.
        let all = self.target.bpf_functions().map_err(|reason| {
            Diagnostic::new(
                Code::ProbeUnverified,
                probe.span,
                format!("can't list the BPF programs to find `{spec}`: {reason}"),
            )
        })?;
        let matches: Vec<_> = all
            .into_iter()
            .filter(|f| program.is_none_or(|id| f.program == id) && pattern::glob(name, &f.name))
            .collect();
        if matches.is_empty() {
            return Err(Diagnostic::new(
                Code::ProbeNotFound,
                probe.span,
                format!("no BPF program loaded on this host has a function matching `{spec}`"),
            )
            .with_note(format!(
                "`scry probes '{kind}:bpf:*'` lists them: only programs with BTF, and not fentry, fexit and other tracing programs, which the kernel doesn't let another trace"
            )));
        }
        for function in matches {
            let point = AttachPoint::BpfProgram {
                function: function.name,
                program: function.program,
                type_id: function.type_id,
                ret,
                span: probe.span,
            };
            if attach.iter().any(|a| a.name() == point.name()) {
                continue;
            }
            // The kernel passes the program's own arguments, or five registers
            // if they don't match its BTF, and doesn't say which. The return
            // value comes after the arguments, so its position isn't known
            // either.
            let unknown = |what: &str| {
                format!(
                    "the kernel doesn't say how a BPF program's {what} passed, so there is nothing to read"
                )
            };
            self.probes.push(ProbeArgs {
                what: point.name().replacen(':', " `", 1) + "`",
                label: point.name(),
                kind: if ret {
                    ProbeKind::Fexit
                } else {
                    ProbeKind::Fentry
                },
                user_memory: false,
                registers: false,
                binary: None,
                fields: Err(unknown("arguments are")),
                retval: Err(unknown("return value is")),
                module: None,
            });
            attach.push(point);
        }
        Ok(())
    }

    // Adds one kernel function, with its arguments (at entry) or its return
    // value (at return) from its BTF signature. `named` is the module given in
    // the script.
    pub(super) fn kernel_function(
        &mut self,
        named: Option<&str>,
        function: &str,
        into: u64,
        kind: FunctionProbe,
        span: Span,
        attach: &mut Vec<AttachPoint>,
    ) -> Result<(), Diagnostic> {
        let duplicate = attach.iter().any(|a| {
            matches!(a, AttachPoint::Function { function: f, into: i, probe, named_module, .. }
                if f == function && *i == into && *probe == kind && named_module.as_deref() == named)
        });
        if duplicate {
            return Ok(());
        }
        let mut point = AttachPoint::Function {
            function: function.to_string(),
            into,
            probe: kind,
            module: None,
            named_module: named.map(str::to_string),
            span,
        };
        let mut module = None;
        let signature = match self.target.btf() {
            Ok(kernel) => match named {
                None => self.target.function_btf(function),
                Some(target::KERNEL) => Ok((kernel, None)),
                Some(named) => self
                    .target
                    .module_btf(named)
                    .map(|btf| (btf, Some(named.to_string()))),
            }
            .and_then(|(btf, found)| {
                module = found;
                btf.function(function)
                    .map(|sig| (btf, sig))
                    .ok_or_else(|| format!("its BTF doesn't describe `{function}`"))
            }),
            Err(reason) => {
                self.warnings.push(Diagnostic::warning(
                    Code::ProbeUnverified,
                    span,
                    format!("couldn't check that kernel function `{function}` exists: {reason}"),
                ));
                Err(reason)
            }
        };
        let (mut fields, retval) = match &signature {
            Err(reason) => (Err(reason.clone()), Err(reason.clone())),
            Ok((btf, sig)) => function_fields(btf, function, sig, kind),
        };
        if into != 0 {
            fields = Err(NO_ARGS_INSIDE.to_string());
        }
        if let AttachPoint::Function { module: m, .. } = &mut point {
            m.clone_from(&module);
        }
        // A trampoline is loaded with the BTF that describes its function.
        if module.is_none()
            && matches!(kind, FunctionProbe::Fentry | FunctionProbe::Fexit)
            && let Some(module) = match named {
                Some(named) => Some(named.to_string()).filter(|m| m != target::KERNEL),
                None => self.target.function_module(function),
            }
        {
            return Err(unsupported(
                span,
                format!(
                    "`{function}` is in kernel module `{module}`, which has no BTF, and {} needs it",
                    kind.name()
                ),
            )
            .with_note(format!(
                "a {} works without it, with no `args`",
                if kind == FunctionProbe::Fentry { "kprobe" } else { "kretprobe" }
            )));
        }
        self.probes.push(ProbeArgs {
            what: point.name().replacen(':', " `", 1) + "`",
            label: point.name(),
            kind: match kind {
                FunctionProbe::Fentry => ProbeKind::Fentry,
                FunctionProbe::Fexit => ProbeKind::Fexit,
                FunctionProbe::Kprobe | FunctionProbe::Kretprobe => ProbeKind::Other,
            },
            user_memory: false,
            registers: matches!(kind, FunctionProbe::Kprobe | FunctionProbe::Kretprobe),
            binary: None,
            fields,
            retval,
            module,
        });
        attach.push(point);
        Ok(())
    }

    // Checks `retval`, which must be the same in every probe of the block.
    pub(super) fn retval(&self, span: Span) -> Result<(TypedExprKind, Type), Diagnostic> {
        Ok(field_value(&self.retval_field(span)?))
    }

    // Returns the field that `retval` reads, which must be the same in every
    // probe of the block.
    pub(super) fn retval_field(&self, span: Span) -> Result<Field, Diagnostic> {
        if self.context.in_userspace() {
            return Err(Diagnostic::new(
                Code::Unsupported,
                span,
                "`retval` describes the traced event, so BEGIN, END and interval blocks don't have it",
            ));
        }
        let mut found: Option<(&Field, &ProbeArgs)> = None;
        for probe in &self.probes {
            let field = probe.retval.as_ref().map_err(|reason| {
                Diagnostic::new(
                    Code::Unsupported,
                    span,
                    format!("{} has no `retval`: {reason}", probe.what),
                )
            })?;
            if let FieldKind::Unsupported(what) = field.kind {
                return Err(unsupported(
                    span,
                    format!(
                        "`retval` is `{}`, and {what} aren't supported yet",
                        field.c_type
                    ),
                ));
            }
            match found {
                Some((first, first_probe)) if first.kind != field.kind => {
                    return Err(Diagnostic::new(
                        Code::TypeMismatch,
                        span,
                        "`retval` differs between the probes of this block",
                    )
                    .with_note(format!(
                        "it is `{}` in `{}`, but `{}` in `{}`",
                        first.c_type, first_probe.label, field.c_type, probe.label
                    )));
                }
                Some(_) => {}
                None => found = Some((field, probe)),
            }
        }
        let (field, _) = found.expect("a kernel block has at least one probe");
        Ok(field.clone())
    }
}
