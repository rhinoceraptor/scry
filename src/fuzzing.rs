//! What the fuzz targets check. Each function takes any bytes, and panics if
//! scry handles them wrongly.
//!
//! The targets in `fuzz/` run these under libFuzzer, which looks for inputs
//! that reach new code (`just fuzz`). `cargo test` runs the same functions on
//! damaged copies of valid input (`props`), so that they are checked on every
//! change. None of them needs root, and none loads anything into the kernel.

use crate::btf::{Btf, Kind};
use crate::codegen::lower::{
    Compiled, CompiledMap, DEFAULT_MAP_ENTRIES, Options, compile, value_size,
};
use crate::codegen::validate;
use crate::kallsyms::{self, Include, KernelSymbols};
use crate::output::{Format, Output, escape_text};
use crate::protocol::{MapEntry, MapSnapshot, Message, Reply, Value};
use crate::remote::{agent, binaries, bootstrap, preflight, ssh, sudo};
use crate::runtime::{maps, shown, stacks};
use crate::symbols::{self, SymbolTable};
use crate::syntax::diagnostic::Diagnostic;
use crate::syntax::on_script_stack;
use crate::syntax::parser::parse;
use crate::syntax::span::Source;
use crate::types::target::{self, FakeKernel, Lookup, Target};
use crate::types::tracepoint::{FieldKind, parse_format};
use crate::types::{check, pattern};
use crate::{addresses, cgroups, elf, flamegraph, format, instructions, timefmt, usdt};

/// A script compiles to a valid program, or gives an error about a place in
/// it. The first byte says whether the kernel has `bpf_loop`.
pub fn script(data: &[u8]) {
    let Some((first, text)) = data.split_first() else {
        return;
    };
    if let Ok(text) = std::str::from_utf8(text) {
        check_script(text, first & 1 == 0);
    }
}

/// Like [`script()`], for text.
pub fn check_script(text: &str, bpf_loop: bool) {
    on_script_stack(|| {
        let Ok(source) = Source::new("-e", text) else {
            return;
        };
        let _ = compile_sound(&source, &FakeKernel { bpf_loop });
    })
    .unwrap();
}

// Compiles a script for `target`. The program must be one that we would load,
// and an error must have a span that is in the script.
fn compile_sound(source: &Source, target: &dyn Target) -> Result<Compiled, Diagnostic> {
    let compiled = parse(source)
        .and_then(|script| check(source, &script, target))
        .and_then(|checked| compile(&checked.script, &Options::new(DEFAULT_MAP_ENTRIES)));
    match &compiled {
        Ok(compiled) => {
            if let Err(violation) = validate::object(&compiled.object) {
                panic!("{violation}");
            }
            elf::build_object(&compiled.object).unwrap();
        }
        Err(diagnostic) => {
            let span = diagnostic.span;
            assert!(span.start <= span.end, "{diagnostic:?}");
            assert!(
                span.end as usize <= source.file_text(span).len(),
                "{diagnostic:?}"
            );
            diagnostic.render(source);
        }
    }
    compiled
}

/// Replies from a hostile host are refused, or printed as text that can't
/// control the terminal and JSON that parses. The first byte chooses how to
/// print them. The replies follow without the lengths of their frames, because
/// those would only make it harder to find valid input.
pub fn replies(data: &[u8]) {
    let Some((&first, mut rest)) = data.split_first() else {
        return;
    };
    let format = [Format::Human, Format::Json, Format::Folded][usize::from(first % 3)];
    let source = Source::new("-e", "BEGIN { exit(); }\n").unwrap();
    let (mut out, mut status) = (Vec::new(), Vec::new());
    let mut output = Output::new(format, &mut out, &mut status);
    while let Ok((reply, after)) = postcard::take_from_bytes::<Reply>(rest) {
        rest = after;
        let Ok(reply) = agent::accept(reply) else {
            break;
        };
        match reply {
            // Only runs print folded stacks.
            Reply::Plan(_) | Reply::Probes(_) | Reply::Doctor(_) if format == Format::Folded => {
                continue;
            }
            Reply::Diagnostic(d) => output.diagnostic(&source, &d.fit_to(&source)),
            Reply::Plan(plan) => output.check_report("-e", &plan),
            Reply::Probes(probes) => output.probes(&probes),
            Reply::Doctor(checks) => output.doctor(&checks),
            Reply::Message(message) => output.message(&message),
            Reply::Failed { code, message, .. } => output.error(&code, &message),
            Reply::Done => break,
        }
        .unwrap();
    }
    drop(output);
    let (out, status) = (
        String::from_utf8(out).unwrap(),
        String::from_utf8(status).unwrap(),
    );
    assert_printable(&status);
    assert_printable(&out);
    match format {
        Format::Json => {
            for line in out.lines() {
                serde_json::from_str::<serde_json::Value>(line).unwrap();
            }
        }
        Format::Human => {}
        Format::Folded => {
            for line in out.lines() {
                let count = line.rsplit_once(' ').map(|(_, count)| count.parse::<u64>());
                assert!(matches!(count, Some(Ok(1..))), "{line:?}");
            }
            draw(&out);
        }
    }
}

// Checks that `text` has nothing that moves the cursor or hides text.
fn assert_printable(text: &str) {
    assert_eq!(escape_text(text), text);
}

/// A flame graph can be drawn from any text, and no name ends up as markup.
pub fn folded(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        draw(text);
    }
}

fn draw(folded: &str) {
    let mut svg = Vec::new();
    if flamegraph::svg(folded, "99 Hz", &mut svg)
        .unwrap()
        .is_none()
    {
        assert!(svg.is_empty());
        return;
    }
    let svg = String::from_utf8(svg).unwrap();
    // Every tag in the file is one of ours. Each box has the same ones.
    let boxes = svg.matches("<g data-name=").count();
    assert!(boxes > 0);
    let frames = &svg[svg.find("<g id=\"frames\">").unwrap()..svg.find("<script>").unwrap()];
    // The group around the boxes adds a tag at each end.
    assert_eq!(frames.matches('<').count(), 7 * boxes + 2);
    // XML allows only these control characters, even as escapes.
    assert!(!svg.chars().any(
        |c| (c.is_ascii_control() && !matches!(c, '\n' | '\t' | '\r'))
            || matches!(c, '\u{fffe}' | '\u{ffff}')
    ));
}

/// Damaged BTF is refused, or gives types that are safe to look up and to
/// write a script with.
pub fn btf(data: &[u8]) {
    if let Ok(btf) = Btf::parse(data) {
        use_btf(btf);
    }
    // A module's BTF continues the types of the kernel's.
    if let Ok(btf) = Btf::parse_split(data, target::fake_btf()) {
        use_btf(btf);
    }
}

// How many functions, and members of a type, to try in scripts.
const MAX_TRIED: usize = 4;

fn use_btf(btf: Btf) {
    let first = btf.base().map_or(0, |base| base.len());
    for id in first as u32..btf.len() as u32 + 2 {
        let _ = btf.size(id);
        let _ = btf.describe(id);
        let _ = btf.function_name(id);
        let _ = btf.member(id, "nope");
        let _ = btf.kind(btf.resolve(id));
    }
    for name in btf.raw_tracepoint_names() {
        let _ = btf.raw_tracepoint(name);
    }
    let mut scripts = Vec::new();
    for function in btf.function_names().filter(|n| is_name(n)).take(MAX_TRIED) {
        let Some(signature) = btf.function(function) else {
            continue;
        };
        scripts.push(format!(
            "kretprobe:{function} {{ printf(\"%d\", retval); }}"
        ));
        for (name, ty) in signature.params.iter().take(MAX_TRIED) {
            if !is_name(name) {
                continue;
            }
            let arg = format!("args.{}", name);
            scripts.push(format!("kprobe:{function} {{ @[{arg}] = count(); }}"));
            let Kind::Ptr { to } = *btf.kind(btf.resolve(*ty)) else {
                continue;
            };
            let (Kind::Struct(composite) | Kind::Union(composite)) = btf.kind(btf.resolve(to))
            else {
                continue;
            };
            let members = btf.members(composite).iter().map(|m| btf.name(m.name));
            for member in members.filter(|n| is_name(n)).take(MAX_TRIED) {
                let value = format!("{arg}->{member}");
                scripts.push(format!("fentry:{function} {{ @[{value}] = count(); }}"));
                scripts.push(format!("fentry:{function} {{ @ = sum({value}[pid]); }}"));
            }
        }
    }
    check_scripts(
        scripts,
        &FuzzedHost {
            btf: Some(btf),
            format: String::new(),
        },
    );
}

// Whether a script can use `name` as the name of a field or function.
fn is_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !name.as_bytes()[0].is_ascii_digit()
}

fn check_scripts(scripts: Vec<String>, target: &(dyn Target + Sync)) {
    on_script_stack(|| {
        for script in scripts {
            let _ = compile_sound(&Source::new("-e", script).unwrap(), target);
        }
    })
    .unwrap();
}

// A host whose kernel describes itself with fuzzed data. Every tracepoint has
// the same format.
struct FuzzedHost {
    btf: Option<Btf>,
    format: String,
}

impl Target for FuzzedHost {
    fn tracepoint(&self, _: &str, _: &str) -> Lookup {
        Lookup::Found(self.format.clone())
    }

    fn tracepoints(&self) -> Result<Vec<(String, String)>, String> {
        Ok(vec![("a".to_string(), "b".to_string())])
    }

    fn btf(&self) -> Result<&Btf, String> {
        self.btf.as_ref().ok_or("no BTF".to_string())
    }
}

/// A tracepoint's format gives fields that scripts can read, or that are
/// refused.
pub fn tracepoint(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let mut scripts = Vec::new();
    for category in ["sched", "syscalls"] {
        for field in parse_format(text, category)
            .iter()
            .filter(|f| is_name(&f.name))
            .take(MAX_TRIED)
        {
            let arg = format!("args.{}", field.name);
            let value = match field.kind {
                FieldKind::Array { .. } => format!("{arg}[cpu], {arg}[0], buf({arg})"),
                _ => arg,
            };
            scripts.push(format!(
                "tracepoint:{category}:b {{ @[{value}] = count(); }}"
            ));
        }
    }
    check_scripts(
        scripts,
        &FuzzedHost {
            btf: None,
            format: text.to_string(),
        },
    );
}

/// The lists in `/proc` and tracefs can have any text, such as the names of
/// processes and files.
pub fn proc_text(data: &[u8]) {
    let _ = shown::parse_passwd(data);
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    for include in [Include::Functions, Include::All] {
        let symbols = KernelSymbols::parse(text, include);
        for address in [0, 1, 0xffff_ffff_8100_0010, u64::MAX] {
            let _ = symbols.frame(address);
            let _ = symbols.perf_frame(address);
            let _ = symbols.name(address);
        }
    }
    let name = text.split_whitespace().nth(2).unwrap_or("vfs_read");
    let _ = kallsyms::find_size(text, None, name);
    let _ = kallsyms::find_size(text, Some("ext4"), name);
    let _ = kallsyms::find_address(data, name);
    let _ = stacks::parse_mappings(text);
    let _ = stacks::parse_identity(text);
    let _ = cgroups::find_mount(text);
    for (name, module) in target::parse_filter_functions(text) {
        assert!(!name.is_empty() && !name.contains(['/', ' ']), "{name:?}");
        // This becomes part of a path.
        assert!(module.is_none_or(|m| target::is_module_name(&m)));
    }
    if let Some((pattern, text)) = text.split_once('\n') {
        pattern::glob(pattern, text);
        assert!(pattern::glob("*", text));
    }
}

/// An ELF file, or the linker's cache, can be damaged. The input starts with
/// an address to look up.
pub fn elf_file(data: &[u8]) {
    let Some((address, data)) = data.split_first_chunk() else {
        return;
    };
    let address = u64::from_le_bytes(*address);
    let _ = symbols::ld_cache_lookup(data, "libc");
    let _ = binaries::static_arch(data);
    let _ = symbols::find_build_id(|offset, len| {
        let start = usize::try_from(offset).ok()?;
        let end = start.checked_add(usize::try_from(len).ok()?)?;
        Some(data.get(start..end)?.to_vec())
    });
    let _ = usdt::parse_notes(data, Some(address), &|_| Some(address));
    let Ok(table) = SymbolTable::parse(data) else {
        return;
    };
    let starts = table.functions().iter().map(|f| f.address);
    for address in starts.take(MAX_TRIED).chain([address]) {
        let _ = table.function_at(address);
        let _ = table.file_offset(address);
        let _ = table.address_of_offset(address);
        for at in [address, address.wrapping_add(3)] {
            let _ = instructions::check(data, &table, at);
            let _ = instructions::check(data, &SymbolTable::default(), at);
        }
    }
    for function in table.functions() {
        let _ = table.extent(function);
        symbols::demangle(&function.name);
    }
    let file = object::File::parse(data).unwrap();
    let _ = addresses::addresses(&file, "main");
    let mappings = stacks::parse_mappings(&format!(
        "{address:x}-{:x} r-xp 00001000 08:01 99 /a",
        address.saturating_add(4096)
    ));
    let _ = addresses::load_bias(&file, &mappings);
}

/// Nothing that a host says in the checks can add to the command that we then
/// run on it.
pub fn host_checks(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let report = preflight::Report::parse(&text);
    for force_temp_file in [false, true] {
        let Ok(plan) = preflight::plan(&report, force_temp_file) else {
            continue;
        };
        let command = bootstrap::command(&plan, 1 << 20);
        let ours = command
            .replace(bootstrap::PYTHON, "")
            .replace(bootstrap::SH, "")
            .replace(sudo::PROMPT, "");
        assert!(
            ours.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b" /_.-'".contains(&b)),
            "{ours:?}"
        );
    }
    if let Err(err) = bootstrap::wait_ready(&mut &data[..]) {
        assert_printable(&format!("{err:#}"));
    }
    let _ = ssh::parse_destination(&text);
}

/// Any bytes are refused as a program or accepted, and never make the checks
/// of our own bytecode panic.
pub fn bytecode(data: &[u8]) {
    let _ = validate::bytecode(data);
}

/// Any format is refused, or prints any arguments as safe text. The format and
/// a string to print are separated by a NUL.
pub fn formats(data: &[u8]) {
    let mut parts = data.splitn(2, |&b| b == 0);
    let Some(Ok(text)) = parts.next().map(std::str::from_utf8) else {
        return;
    };
    let bytes = parts.next().unwrap_or_default();
    match format::parse(text) {
        Ok(format) => {
            let number = bytes.first_chunk().map_or(-1, |b| i64::from_le_bytes(*b));
            for value in [
                Value::Int(number),
                Value::Uint(number as u64),
                Value::Str(bytes.to_vec()),
                Value::Bytes(bytes.to_vec()),
                Value::Tuple(vec![Value::Str(bytes.to_vec()), Value::Int(number)]),
            ] {
                let args = vec![value; format.conversions().count()];
                let shown = format.render(&args);
                let literal = |s: &str| s.chars().filter(|c| c.is_control()).count();
                assert!(literal(&shown) <= literal(text), "{shown:?}");
            }
        }
        Err(err) => assert!(text[err.offset..].starts_with('%')),
    }
    if timefmt::check(text).is_ok()
        && let Some(seconds) = bytes.first_chunk()
        && let Some(moment) = timefmt::Moment::local(i64::from_le_bytes(*seconds).into())
    {
        timefmt::format(text, &moment);
    }
}

// One map of every kind, with a key of every type that is shown without asking
// the host about it.
const MAPS: &str = r#"
tracepoint:a:b {
    @count[comm, pid, args.a] = count();
    @sum[args.big] = sum(args.a);
    @min = min(args.a);
    @max[args.b] = max(args.b);
    @avg[args.path] = avg(args.big);
    @avgu = avg(args.b);
    @stats[args.name] = stats(args.big);
    @hist[kstack] = hist(args.big);
    @lhist[pid] = lhist(args.a, -10, 100, 7);
    @llhist[buf(args.name)] = llhist(args.b, 10, 0, 3, 10);
    @value[tid] = args.big;
    @string[pid] = comm;
    @tuple[pid] = (pid, comm);
    @series[pid] = tseries(args.a, 1s, 10);
}
"#;

fn compiled_maps() -> &'static [CompiledMap] {
    static MAPS_ONCE: std::sync::OnceLock<Vec<CompiledMap>> = std::sync::OnceLock::new();
    MAPS_ONCE.get_or_init(|| {
        let source = Source::new("-e", MAPS).unwrap();
        match compile_sound(&source, &FakeKernel { bpf_loop: true }) {
            Ok(compiled) => compiled.maps,
            Err(diagnostic) => panic!("{}", diagnostic.render(&source)),
        }
    })
}

/// A map's entries can have any bytes, because traced programs choose the
/// values. The first byte chooses the map, and the second how many CPUs there
/// are.
pub fn map_entries(data: &[u8]) {
    let [map, cpus, rest @ ..] = data else {
        return;
    };
    let compiled = &compiled_maps()[usize::from(*map) % compiled_maps().len()];
    let cpus = if compiled.is_shared() {
        1
    } else {
        usize::from(cpus % 4) + 1
    };
    // An array has one entry, without a key.
    let key = if compiled.is_array() {
        0
    } else {
        compiled.kernel_key_size() as usize
    };
    let value = value_size(compiled.info.value) as usize * cpus;
    let entries: Vec<(Vec<u8>, Vec<u64>)> = rest
        .chunks_exact(key + value)
        .map(|entry| {
            let (key, value) = entry.split_at(key);
            let words = value.as_chunks::<8>().0;
            (
                key.to_vec(),
                words.iter().map(|w| u64::from_le_bytes(*w)).collect(),
            )
        })
        .collect();
    let name_stack = |key, _, _| Value::Stack {
        frames: vec![format!("{key:#x}")],
        lost: None,
    };
    let shown = shown::Shown::new(Vec::new(), Vec::new());
    let entries = maps::merge_entries(compiled, entries, Some(&name_stack), &shown);
    // Our programs only write buckets that exist.
    let entries: Vec<MapEntry> = entries
        .into_iter()
        .filter(|entry| entry.value.has_valid_buckets())
        .collect();
    let message = Message::Map(MapSnapshot {
        name: "@".to_string(),
        entries,
        failed_updates: 0,
        evicted: false,
        divided_by: None,
    });
    for format in [Format::Human, Format::Json, Format::Folded] {
        let (mut out, mut status) = (Vec::new(), Vec::new());
        Output::new(format, &mut out, &mut status)
            .message(&message)
            .unwrap();
        assert_printable(std::str::from_utf8(&out).unwrap());
    }
}

#[cfg(test)]
mod props;
