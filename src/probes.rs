//! Searches the probes of a host, for `scry probes`.

use crate::protocol::{ProbeArg, ProbeInfo};
use crate::types::FunctionProbe;
use crate::types::events::EventKind;
use crate::types::iterators::IteratorKind;
use crate::types::pattern::{Pattern, glob};
use crate::types::target::{BPF, KERNEL, LocalTarget, Lookup, Target};
use crate::types::tracepoint::{Field, FieldKind, parse_format};

/// The most probes that one search returns, which limits the size of the
/// reply.
pub const MAX_PROBES: usize = 20_000;

/// Finds the probes that match `pattern`, or all probes without one, in name
/// order. With `with_args`, each has its arguments. See [`Pattern`] for how
/// tracepoints are matched.
///
/// A kind before the first `:` limits the search:
///
/// - `kprobe:`, `kretprobe:`, `fentry:` and `fexit:` only search kernel
///   functions. `kprobe:MODULE:` only searches those of one module.
/// - `tracepoint:` only searches tracepoints.
/// - `rawtracepoint:` searches tracepoints by name, without a category.
/// - `software:` and `hardware:` list the events counted by the kernel and the
///   CPU.
/// - `iter:` lists the iterators.
/// - `uprobe:`, `uretprobe:` and `usdt:` search a program or library.
///
/// Without a kind, tracepoints come first and then kernel functions, listed as
/// kprobes. A kind with wildcards, such as `k*probe:`, searches every kind
/// that it matches (see `by_kinds`).
pub fn search(pattern: Option<&str>, with_args: bool) -> Result<Vec<ProbeInfo>, String> {
    // Replace a short kind with its full name, as in `k:vfs_*`.
    let text = match pattern.unwrap_or("").split_once(':') {
        Some((kind, rest)) => format!("{}:{rest}", crate::syntax::ast::probe_kind(kind)),
        None => pattern.unwrap_or("").to_string(),
    };
    let text = text.as_str();
    if let Some(found) = by_kinds(text, with_args) {
        return found;
    }
    if let Some((kind @ ("uprobe" | "uretprobe"), rest)) = text.split_once(':') {
        return user_functions(kind, rest, with_args);
    }
    if let Some(("rawtracepoint", rest)) = text.split_once(':') {
        return raw_tracepoints(rest, with_args);
    }
    if let Some(("usdt", rest)) = text.split_once(':') {
        return usdt_probes(rest, with_args);
    }
    if let Some(("iter", rest)) = text.split_once(':') {
        return iterators(rest, with_args);
    }
    if let Some((kind, rest)) = text.split_once(':')
        && let Some(kind) = EventKind::from_name(kind)
    {
        return Ok(counted_events(kind, rest));
    }
    let (kind, rest) = match text.split_once(':') {
        Some(("tracepoint", rest)) => (Some(None), rest),
        Some((kind, rest)) => match FunctionProbe::from_name(kind) {
            Some(kind) => (Some(Some(kind)), rest),
            None => (None, text),
        },
        None => (None, text),
    };
    let mut found = Vec::new();
    if matches!(kind, None | Some(None)) {
        tracepoints(&Pattern::new(rest), with_args, &mut found)?;
    }
    match kind {
        Some(Some(kind)) => kernel_functions(rest, kind, true, with_args, &mut found)?,
        // Without BTF, only tracepoints can be listed.
        None => {
            let _ = kernel_functions(rest, FunctionProbe::Kprobe, false, with_args, &mut found);
        }
        Some(None) => {}
    }
    Ok(found)
}

// `rawtracepoint:PATTERN`: finds tracepoints by name, with the arguments that
// the kernel passes to them.
fn raw_tracepoints(text: &str, with_args: bool) -> Result<Vec<ProbeInfo>, String> {
    let pattern = if text.contains(['*', '?']) {
        text.to_string()
    } else {
        format!("*{text}*")
    };
    let mut found = Vec::new();
    for (name, module) in LocalTarget.raw_tracepoints()? {
        if !glob(&pattern, &name) {
            continue;
        }
        if found.len() == MAX_PROBES {
            break;
        }
        let args = with_args.then(|| {
            let btf = match &module {
                Some(module) => LocalTarget.module_btf(module),
                None => LocalTarget.btf(),
            };
            btf.ok()
                .and_then(|btf| Some((btf, btf.raw_tracepoint(&name)?)))
                .map(|(btf, sig)| {
                    crate::types::raw_tracepoint_fields(btf, &sig)
                        .iter()
                        .map(describe_field)
                        .collect()
                })
                .unwrap_or_default()
        });
        found.push(ProbeInfo {
            name: format!("rawtracepoint:{name}"),
            args,
            retval: None,
        });
    }
    Ok(found)
}

// `iter:PATTERN`: finds the iterators that this kernel has.
fn iterators(text: &str, with_args: bool) -> Result<Vec<ProbeInfo>, String> {
    let pattern = if text.contains(['*', '?']) {
        text.to_string()
    } else {
        format!("*{text}*")
    };
    let btf = LocalTarget.btf()?;
    let mut found = Vec::new();
    for iterator in IteratorKind::ALL {
        if !glob(&pattern, iterator.name()) {
            continue;
        }
        if let Some(context) = iterator.context(btf) {
            found.push(ProbeInfo {
                name: format!("iter:{}", iterator.name()),
                args: with_args.then(|| context.fields.iter().map(describe_field).collect()),
                retval: None,
            });
        }
    }
    Ok(found)
}

// `software:PATTERN` or `hardware:PATTERN`: finds events, each shown with its
// default period. Whether this machine has a hardware counter for an event
// isn't known until a probe is attached.
fn counted_events(kind: EventKind, text: &str) -> Vec<ProbeInfo> {
    let pattern = if text.contains(['*', '?']) {
        text.to_string()
    } else {
        format!("*{text}*")
    };
    kind.events()
        .iter()
        .filter(|event| glob(&pattern, event.name))
        .map(|event| ProbeInfo {
            name: format!("{}:{}:{}", kind.name(), event.name, event.period),
            args: None,
            retval: None,
        })
        .collect()
}

/// The kinds of probe that can be matched with wildcards. Raw tracepoints,
/// iterators, and software and hardware events aren't included, so that
/// `r*:*`, `i*:*`, `s*:*` and `h*:*` still match tracepoint categories.
const KINDS: [&str; 8] = [
    "tracepoint",
    "kprobe",
    "kretprobe",
    "fentry",
    "fexit",
    "uprobe",
    "uretprobe",
    "usdt",
];

// Searches every kind that matches the part of `text` before the first `:`, if
// that part has wildcards. For example, `k*probe:vfs_read` searches both
// `kprobe:vfs_read` and `kretprobe:vfs_read`.
//
// Returns `None` if it matches no kind, as with `s?hed:*`, which is a
// tracepoint category. Kinds whose search fails are left out unless all of
// them fail. For example, `uprobe` fails for `*:vfs_read` because there is no
// program called `vfs_read`.
fn by_kinds(text: &str, with_args: bool) -> Option<Result<Vec<ProbeInfo>, String>> {
    let (kind, rest) = text.split_once(':')?;
    if !kind.contains(['*', '?']) {
        return None;
    }
    let kinds = matching_kinds(kind);
    if kinds.is_empty() {
        return None;
    }
    let mut found = Vec::new();
    let mut failure = None;
    let mut succeeded = false;
    for kind in kinds {
        match search(Some(&format!("{kind}:{rest}")), with_args) {
            Ok(probes) => {
                succeeded = true;
                found.extend(probes);
            }
            Err(why) => {
                failure.get_or_insert(why);
            }
        }
    }
    found.truncate(MAX_PROBES);
    Some(match failure {
        Some(why) if !succeeded => Err(why),
        _ => Ok(found),
    })
}

fn matching_kinds(pattern: &str) -> Vec<&'static str> {
    KINDS
        .into_iter()
        .filter(|kind| glob(pattern, kind))
        .collect()
}

fn tracepoints(
    pattern: &Pattern,
    with_args: bool,
    found: &mut Vec<ProbeInfo>,
) -> Result<(), String> {
    for (category, name) in LocalTarget.tracepoints()? {
        if !pattern.matches(&category, &name) {
            continue;
        }
        if found.len() == MAX_PROBES {
            break;
        }
        let args = with_args.then(|| match LocalTarget.tracepoint(&category, &name) {
            Lookup::Found(text) => describe_args(&text, &category),
            _ => Vec::new(),
        });
        found.push(ProbeInfo {
            name: format!("tracepoint:{category}:{name}"),
            args,
            retval: None,
        });
    }
    Ok(())
}

// Finds kernel functions. If `module_ok` is set, a pattern with a `:` starts
// with a module, as in `kprobe:nf_conntrack:*`. That is only allowed after a
// kind, because `sched:*` on its own is a tracepoint category.
fn kernel_functions(
    text: &str,
    kind: FunctionProbe,
    module_ok: bool,
    with_args: bool,
    found: &mut Vec<ProbeInfo>,
) -> Result<(), String> {
    if module_ok
        && kind.one_function_per_program()
        && let Some((BPF, pattern)) = text.split_once(':')
    {
        return bpf_functions(pattern, kind, found);
    }
    let (module, text) = match text.split_once(':') {
        Some((module, text)) if module_ok && !text.contains(':') => (Some(module), text),
        Some(_) => return Ok(()),
        None => (None, text),
    };
    let pattern = if text.contains(['*', '?']) {
        text.to_string()
    } else {
        format!("*{text}*")
    };
    let functions = match module {
        Some(module) => LocalTarget.functions_in(module)?,
        None => LocalTarget.kernel_functions()?,
    };
    for function in functions {
        if !glob(&pattern, &function) {
            continue;
        }
        if found.len() == MAX_PROBES {
            break;
        }
        let types = with_args
            .then(|| match module {
                Some(module) if module != KERNEL => LocalTarget.module_btf(module).ok(),
                _ => LocalTarget.function_btf(&function).ok().map(|(btf, _)| btf),
            })
            .flatten();
        let signature = types.and_then(|btf| Some((btf, btf.function(&function)?)));
        let (args, retval) = match signature {
            Some((btf, sig)) => {
                let (args, retval) = crate::types::function_fields(btf, &function, &sig, kind);
                (
                    Some(
                        args.map(|a| a.iter().map(describe_field).collect())
                            .unwrap_or_default(),
                    ),
                    retval.ok().map(|r| describe_field(&r)),
                )
            }
            _ => (None, None),
        };
        found.push(ProbeInfo {
            name: match module {
                Some(module) => format!("{}:{module}:{function}", kind.name()),
                None => format!("{}:{function}", kind.name()),
            },
            args,
            retval,
        });
    }
    Ok(())
}

// `fentry:bpf:PATTERN` or `fentry:bpf:ID:PATTERN`: finds the functions of
// loaded BPF programs.
fn bpf_functions(
    text: &str,
    kind: FunctionProbe,
    found: &mut Vec<ProbeInfo>,
) -> Result<(), String> {
    let (program, text) = match text.split_once(':') {
        Some((program, text)) => (program, text),
        None => ("*", text),
    };
    let pattern = if text.contains(['*', '?']) {
        text.to_string()
    } else {
        format!("*{text}*")
    };
    let functions = LocalTarget
        .bpf_functions()
        .map_err(|reason| format!("can't list the BPF programs: {reason}"))?;
    for function in functions {
        if !glob(program, &function.program.to_string()) || !glob(&pattern, &function.name) {
            continue;
        }
        if found.len() == MAX_PROBES {
            break;
        }
        found.push(ProbeInfo {
            name: format!("{}:bpf:{}:{}", kind.name(), function.program, function.name),
            args: None,
            retval: None,
        });
    }
    Ok(())
}

// Returns the files named by a user probe, with their symbols. That is a
// single file, unless the name is an absolute path with wildcards, which gives
// every ELF file that it matches.
fn user_files(
    binary: &str,
) -> Result<Vec<(std::path::PathBuf, crate::symbols::SymbolTable)>, String> {
    if !binary.contains(['*', '?']) {
        return Ok(vec![LocalTarget.user_functions(binary)?]);
    }
    LocalTarget
        .user_binaries(binary)?
        .into_iter()
        .map(|path| match path.to_str() {
            Some(name) => LocalTarget.user_functions(name),
            None => Err(format!(
                "{} matches, and its path isn't UTF-8",
                path.display()
            )),
        })
        .collect()
}

// `uprobe:BINARY:PATTERN`: finds the functions of a program or library.
fn user_functions(kind: &str, text: &str, with_args: bool) -> Result<Vec<ProbeInfo>, String> {
    let (binary, pattern) = text.rsplit_once(':').unwrap_or((text, "*"));
    let pattern = if pattern.contains(['*', '?']) {
        pattern.to_string()
    } else {
        format!("*{pattern}*")
    };
    let mut names = Vec::new();
    for (path, table) in user_files(binary)? {
        let mut found: Vec<String> = table
            .functions()
            .iter()
            .filter(|f| glob(&pattern, &f.name))
            .map(|f| format!("{}:{}", path.display(), f.name))
            .collect();
        found.sort_unstable();
        names.extend(found);
    }
    names.truncate(MAX_PROBES);
    let (args, retval) = crate::types::user_fields(kind == "uretprobe");
    Ok(names
        .into_iter()
        .map(|name| ProbeInfo {
            name: format!("{kind}:{name}"),
            args: with_args.then(|| {
                args.as_ref()
                    .map(|a| a.iter().map(describe_field).collect())
                    .unwrap_or_default()
            }),
            retval: with_args
                .then(|| retval.as_ref().ok().map(describe_field))
                .flatten(),
        })
        .collect())
}

// `usdt:BINARY` or `usdt:BINARY:PATTERN`, which matches `PROVIDER:NAME`: finds
// the USDT probes of a program or library. A probe with several sites is
// listed once, with the arguments of its first site.
fn usdt_probes(text: &str, with_args: bool) -> Result<Vec<ProbeInfo>, String> {
    let (binary, pattern) = match text.split_once(':') {
        Some((binary, pattern)) => (binary, pattern),
        None => (text, "*"),
    };
    let pattern = if pattern.contains(['*', '?']) {
        pattern.to_string()
    } else {
        format!("*{pattern}*")
    };
    let files = user_files(binary)?;
    let mut seen = std::collections::BTreeMap::new();
    for (path, table) in &files {
        for probe in table.usdt() {
            let name = format!("{}:{}", probe.provider, probe.name);
            if glob(&pattern, &name) {
                seen.entry((path, name)).or_insert(probe);
            }
        }
    }
    Ok(seen
        .into_iter()
        .take(MAX_PROBES)
        .map(|((path, name), probe)| ProbeInfo {
            name: format!("usdt:{}:{name}", path.display()),
            args: with_args.then(|| {
                probe
                    .args
                    .iter()
                    .enumerate()
                    .map(|(i, arg)| describe_field(&crate::types::usdt_field(i, arg)))
                    .collect()
            }),
            retval: None,
        })
        .collect())
}

// Describes a tracepoint's arguments as they appear in a script.
fn describe_args(format: &str, category: &str) -> Vec<ProbeArg> {
    parse_format(format, category)
        .iter()
        .map(describe_field)
        .collect()
}

fn describe_field(field: &Field) -> ProbeArg {
    ProbeArg {
        // The tracepoint parser stores the length of an array separately from
        // its type.
        c_type: match field.kind {
            FieldKind::CharArray { len } if field.btf_type.is_none() => {
                format!("{}[{len}]", field.c_type)
            }
            _ => field.c_type.clone(),
        },
        ty: match field.kind {
            FieldKind::Int { signed: true, .. } => "int".to_string(),
            FieldKind::Int { signed: false, .. } => "uint".to_string(),
            FieldKind::Pointer => "pointer".to_string(),
            FieldKind::CharArray { len } => format!("string[{len}]"),
            FieldKind::Array { len, signed, .. } => {
                format!("{}[{len}]", if signed { "int" } else { "uint" })
            }
            FieldKind::DataLoc => format!("string[{}]", crate::types::DEFAULT_STR_LEN),
            FieldKind::Unsupported(why) => format!("unsupported: {why}"),
        },
        name: field.name.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_kinds_with_wildcards() {
        assert_eq!(matching_kinds("k*probe"), ["kprobe", "kretprobe"]);
        assert_eq!(matching_kinds("f*"), ["fentry", "fexit"]);
        assert_eq!(matching_kinds("u*"), ["uprobe", "uretprobe", "usdt"]);
        assert_eq!(matching_kinds("*").len(), KINDS.len());
        // This is a tracepoint category, not a kind.
        assert!(matching_kinds("s?hed").is_empty());
        assert!(by_kinds("s?hed:*", false).is_none());
        assert!(by_kinds("kprobe:vfs_*", false).is_none());
        assert!(by_kinds("vfs_read", false).is_none());
    }

    #[test]
    fn describes_arguments() {
        let format = "\
\tfield:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;
\tfield:char prev_comm[16];\toffset:8;\tsize:16;\tsigned:0;
\tfield:pid_t prev_pid;\toffset:24;\tsize:4;\tsigned:1;
\tfield:const char * filename;\toffset:32;\tsize:8;\tsigned:0;
";
        let args = describe_args(format, "sched");
        let shown: Vec<_> = args
            .iter()
            .map(|a| (a.name.as_str(), a.ty.as_str(), a.c_type.as_str()))
            .collect();
        assert_eq!(
            shown,
            [
                ("prev_comm", "string[16]", "char[16]"),
                ("prev_pid", "int", "pid_t"),
                ("filename", "pointer", "const char *")
            ]
        );
    }
}
