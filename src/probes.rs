//! Searching the probes a host has, for `creeprs probes`.

use crate::protocol::{ProbeArg, ProbeInfo};
use crate::types::pattern::Pattern;
use crate::types::target::{LocalTarget, Lookup, Target};
use crate::types::tracepoint::{FieldKind, parse_format};

/// The most probes one search returns, as a bound on the reply.
pub const MAX_PROBES: usize = 20_000;

/// Finds the tracepoints matching `pattern` (all of them without one), in
/// name order, with their arguments if `with_args`. See [`Pattern`].
pub fn search(pattern: Option<&str>, with_args: bool) -> Result<Vec<ProbeInfo>, String> {
    let pattern = Pattern::new(pattern.unwrap_or(""));
    let mut found = Vec::new();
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
        });
    }
    Ok(found)
}

// A tracepoint's arguments as a script sees them.
fn describe_args(format: &str, category: &str) -> Vec<ProbeArg> {
    parse_format(format, category)
        .into_iter()
        .map(|field| ProbeArg {
            // The parser keeps an array's length apart from its type.
            c_type: match field.kind {
                FieldKind::CharArray { len } => format!("{}[{len}]", field.c_type),
                _ => field.c_type.clone(),
            },
            ty: match field.kind {
                FieldKind::Int { signed: true, .. } => "int".to_string(),
                FieldKind::Int { signed: false, .. } => "uint".to_string(),
                FieldKind::Pointer => "pointer".to_string(),
                FieldKind::CharArray { len } => format!("string[{len}]"),
                FieldKind::Unsupported(why) => format!("unsupported: {why}"),
            },
            name: field.name,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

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
