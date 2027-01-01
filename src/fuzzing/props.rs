//! Runs the fuzz targets on damaged copies of valid input, and writes the
//! valid input to files for libFuzzer to start from.

use std::time::Duration;

use object::write::{Object, StandardSegment, Symbol, SymbolSection};
use object::{Architecture, BinaryFormat, Endianness, SectionKind, SymbolFlags, SymbolScope};
use proptest::prelude::*;
use proptest::strategy::ValueTree;
use proptest::test_runner::TestRunner;

use super::*;
use crate::btf::builder::Builder;
use crate::codegen::strategies::{FAKE, script as any_script};
use crate::protocol::strategies::{aggregate, value};
use crate::protocol::{
    CheckStatus, DoctorCheck, Limits, MapMeta, PairMeta, PairStats, Plan, ProbeArg, ProbeInfo,
    Process, Report, StopReason, TargetInfo,
};
use crate::syntax::diagnostic::{Code, Severity};
use crate::syntax::span::Span;

struct Fuzzed {
    // The name of the file in `fuzz/fuzz_targets`, and of its corpus.
    name: &'static str,
    run: fn(&[u8]),
    seeds: fn() -> Vec<Vec<u8>>,
}

const TARGETS: &[Fuzzed] = &[
    Fuzzed {
        name: "script",
        run: script,
        seeds: scripts,
    },
    Fuzzed {
        name: "replies",
        run: replies,
        seeds: reply_streams,
    },
    Fuzzed {
        name: "folded",
        run: folded,
        seeds: || texts(&["bash;main;read 3\nsshd;main;poll 1\na;<b>&\"c 2\n"]),
    },
    Fuzzed {
        name: "btf",
        run: btf,
        seeds: btf_files,
    },
    Fuzzed {
        name: "tracepoint",
        run: tracepoint,
        seeds: || texts(&[TRACEPOINT]),
    },
    Fuzzed {
        name: "proc_text",
        run: proc_text,
        seeds: || texts(PROC_TEXTS),
    },
    Fuzzed {
        name: "elf_file",
        run: elf_file,
        seeds: elf_files,
    },
    Fuzzed {
        name: "host_checks",
        run: host_checks,
        seeds: || texts(HOST_CHECKS),
    },
    Fuzzed {
        name: "bytecode",
        run: bytecode,
        seeds: programs,
    },
    Fuzzed {
        name: "formats",
        run: formats,
        seeds: || {
            texts(&[
                "%-5d|%05u|%+d|% d|%#x|%X|%o|%p|%%\n\0\x01\x02\x03\x04\x05\x06\x07\x08",
                "%s %10.3s %c %rx %rh %r\n\0a\x1b[2J\u{202e}",
                "%Y-%m-%d %H:%M:%S.%f %z %Z %j %a %A %b %B %p %I %s %F %T %D %R %e %y\0\0\0\0\0\0\0\0\0",
            ])
        },
    },
    Fuzzed {
        name: "map_entries",
        run: map_entries,
        seeds: || (0..compiled_maps().len() as u8).map(entries).collect(),
    },
];

fn texts(texts: &[&str]) -> Vec<Vec<u8>> {
    texts.iter().map(|text| text.as_bytes().to_vec()).collect()
}

const TRACEPOINT: &str = "name: sched_switch
ID: 310
format:
\tfield:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;

\tfield:char prev_comm[16];\toffset:8;\tsize:16;\tsigned:0;
\tfield:pid_t prev_pid;\toffset:24;\tsize:4;\tsigned:1;
\tfield:__data_loc char[] name;\toffset:28;\tsize:4;\tsigned:0;
\tfield:const char * path;\toffset:32;\tsize:8;\tsigned:0;
\tfield:unsigned long args[6];\toffset:40;\tsize:48;\tsigned:0;
";

const PROC_TEXTS: &[&str] = &[
    "0000000000001000 A cpu_number\nffffffff81000000 T _stext\nffffffff81000010 t vfs_read\n\
     ffffffffc0000000 t ext4_read\t[ext4]\nffffffffc0000100 d data\t[ext4]\n",
    "55d0c0a20000-55d0c0b00000 r-xp 00020000 fd:1a 1234    /usr/bin/bash\n\
     7ffd1c5f0000-7ffd1c5f2000 r-xp 00000000 00:00 0       [vdso]\n",
    "4242 (a b) c) S 1 4242 4242 0 -1 4194304 100 0 0 0 1 2 0 0 20 0 1 0 123456 1000000 200 \
     18446744073709551615 94558866530304 94558866600000 140735000000000 0 0 0 0 0",
    "sysfs /sys sysfs rw 0 0\ncgroup2 /sys/fs/cgroup cgroup2 rw,nosuid 0 0\n",
    "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534::/:/bin/false\n",
    "vfs_read\next4_.cold [ext4]\nweird name\n",
    "sched*:?_switch\nsched:sched_switch",
];

const HOST_CHECKS: &[&str] = &[
    "arch=x86_64\nkernel=6.12.48+deb13-amd64\nuid=0\nbtf=yes\npython=yes\nmemfd_noexec=1\n\
     execdir=/tmp\n",
    "arch=aarch64\nkernel=5.15.0\nuid=1000\nsudo=password\nexecdir=/var/tmp\n",
    "arch=x86_64\nkernel=6.1\nuid=1000\nsudo=yes\nexecdir=/dev/shm\n",
    "scry-ready\n",
    "ssh://me@[::1]:2222/",
];

// Returns values that a strategy gives, which are the same on every run.
fn samples<T: std::fmt::Debug>(strategy: impl Strategy<Value = T>, count: usize) -> Vec<T> {
    let mut runner = TestRunner::deterministic();
    (0..count)
        .map(|_| strategy.new_tree(&mut runner).unwrap().current())
        .collect()
}

fn scripts() -> Vec<Vec<u8>> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples");
    let mut texts = samples(any_script(&FAKE), 40);
    for dir in [dir.join("tools"), dir] {
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            if entry.path().extension().is_some_and(|e| e == "scry") {
                texts.push(std::fs::read_to_string(entry.path()).unwrap());
            }
        }
    }
    let inputs = texts.iter().enumerate();
    inputs
        .map(|(i, text)| [&[i as u8], text.as_bytes()].concat())
        .collect()
}

fn programs() -> Vec<Vec<u8>> {
    let mut all = Vec::new();
    for text in samples(any_script(&FAKE), 40) {
        let source = Source::new("-e", text).unwrap();
        let Ok(compiled) = compile_sound(&source, &FakeKernel { bpf_loop: true }) else {
            continue;
        };
        for program in &compiled.object.programs {
            let mut code = Vec::new();
            program.insns.iter().for_each(|insn| insn.encode(&mut code));
            all.push(code);
        }
    }
    all
}

fn btf_files() -> Vec<Vec<u8>> {
    let add = |b: &mut Builder| {
        let int = b.int("int", 4, true);
        let char = b.int("char", 1, true);
        let comm = b.array(char, 16);
        let flags = b.enumeration("flags", 4);
        let ints = b.array(int, 4);
        let inner = b.composite("", 4, true, &[("a", int, 0, 0), ("b", flags, 0, 0)]);
        let task = b.next_id() + 1;
        let task = b.ptr(task);
        b.composite(
            "task",
            56,
            false,
            &[
                ("pid", int, 0, 0),
                ("", inner, 32, 0),
                ("comm", comm, 64, 0),
                ("bits", int, 192, 3),
                ("list", ints, 224, 0),
                ("parent", task, 384, 0),
            ],
        );
        b.function("wake", &[("p", task), ("n", int)], int);
        b.raw_tracepoint("sched", &[("p", task)]);
        b.build()
    };
    vec![
        add(&mut Builder::new()),
        add(&mut Builder::split(target::fake_btf())),
    ]
}

fn elf_files() -> Vec<Vec<u8>> {
    let mut elf = Object::new(BinaryFormat::Elf, Architecture::X86_64, Endianness::Little);
    let text = elf.add_section(
        elf.segment_name(StandardSegment::Text).to_vec(),
        b".text".to_vec(),
        SectionKind::Text,
    );
    // xor %eax,%eax; mov $42,%eax; ret, and padding.
    let code = [0x31, 0xc0, 0xb8, 42, 0, 0, 0, 0xc3, 0x90, 0x90];
    elf.append_section_data(text, &code.repeat(8), 16);
    for (i, name) in ["main", "_ZN3foo3barEi", "_RNvC1a4main"].iter().enumerate() {
        elf.add_symbol(Symbol {
            name: name.as_bytes().to_vec(),
            value: 10 * i as u64 + 10,
            size: 10,
            kind: object::SymbolKind::Text,
            scope: SymbolScope::Dynamic,
            weak: false,
            section: SymbolSection::Section(text),
            flags: SymbolFlags::None,
        });
    }
    let note = |name: &[u8], kind: u32, desc: &[u8]| {
        let mut note = Vec::new();
        note.extend((name.len() as u32).to_le_bytes());
        note.extend((desc.len() as u32).to_le_bytes());
        note.extend(kind.to_le_bytes());
        for part in [name, desc] {
            note.extend(part);
            note.resize(note.len().next_multiple_of(4), 0);
        }
        note
    };
    let probe = [
        &[0x10, 0, 0, 0, 0, 0, 0, 0].repeat(3),
        &b"app\0start\0-4@%edi 8@-8(%rbp) 8@main+4(%rip) 4@$7\0"[..],
    ]
    .concat();
    let probes = note(b"stapsdt\0", 3, &probe);
    let build_id = note(b"GNU\0", 3, &[0xab; 20]);
    let unwind = [
        &[1, 0x1b, 0x03, 0x3b][..],
        &[0, 0, 0, 0],
        &[1, 0, 0, 0],
        &[0x10, 0, 0, 0, 0, 0, 0, 0],
    ]
    .concat();
    for (name, data, kind) in [
        (".note.stapsdt", &probes, SectionKind::Note),
        (".note.gnu.build-id", &build_id, SectionKind::Note),
        (".eh_frame_hdr", &unwind, SectionKind::ReadOnlyData),
    ] {
        let section = elf.add_section(Vec::new(), name.as_bytes().to_vec(), kind);
        elf.append_section_data(section, data, 4);
    }
    let object = elf.write().unwrap();
    let program = with_segments(&object, &build_id);
    [object, program, probes, linker_cache()]
        .iter()
        .map(|data| [&20u64.to_le_bytes(), &data[..]].concat())
        .collect()
}

// Adds program headers to an object file: one that maps the whole file as
// code, and one for a note.
fn with_segments(object: &[u8], note: &[u8]) -> Vec<u8> {
    let mut elf = object.to_vec();
    let note_at = elf.len() as u64;
    elf.extend(note);
    elf.resize(elf.len().next_multiple_of(8), 0);
    let headers = elf.len() as u64;
    for (kind, offset, size) in [(1u32, 0, note_at), (4, note_at, note.len() as u64)] {
        elf.extend(kind.to_le_bytes());
        // Readable and executable.
        elf.extend(5u32.to_le_bytes());
        for field in [offset, offset, offset, size, size, 4] {
            elf.extend(field.to_le_bytes());
        }
    }
    // ET_EXEC, then where the headers are, their size and how many.
    elf[16..18].copy_from_slice(&2u16.to_le_bytes());
    elf[32..40].copy_from_slice(&headers.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&2u16.to_le_bytes());
    elf
}

fn linker_cache() -> Vec<u8> {
    let strings = b"libc.so.6\0/lib/libc.so.6\0";
    let flags: u32 = if cfg!(target_arch = "x86_64") {
        0x0303
    } else {
        0x0a03
    };
    let mut cache = b"glibc-ld.so.cache1.1".to_vec();
    cache.extend(1u32.to_le_bytes());
    cache.extend((strings.len() as u32).to_le_bytes());
    cache.resize(48, 0);
    for word in [flags, 72, 82, 0, 0, 0] {
        cache.extend(word.to_le_bytes());
    }
    cache.extend(strings);
    cache
}

fn entries(map: u8) -> Vec<u8> {
    let mut input = vec![map, 1];
    input.extend((0..512u64).flat_map(|i| (i % 5).to_le_bytes()));
    input
}

// A stream with every kind of reply, for each way of printing them, and then
// streams with generated values.
fn reply_streams() -> Vec<Vec<u8>> {
    let mut streams = Vec::new();
    for replies in std::iter::once(every_reply()).chain(generated_replies()) {
        let encoded: Vec<u8> = replies
            .iter()
            .flat_map(|reply| postcard::to_vec(reply).unwrap())
            .collect();
        streams.extend((0..3).map(|format| [&[format], &encoded[..]].concat()));
    }
    streams
}

fn generated_replies() -> impl Iterator<Item = Vec<Reply>> {
    let values = prop::collection::vec(value(), 0..4);
    let entry = (prop::collection::vec(value(), 0..3), aggregate());
    samples((values, prop::collection::vec(entry, 0..4)), 40)
        .into_iter()
        .map(|(args, entries)| {
            let entries = entries
                .into_iter()
                .map(|(key, value)| MapEntry { key, value })
                .filter(|entry| entry.value.has_valid_buckets())
                .collect();
            vec![
                Reply::Message(started()),
                Reply::Message(Message::Printf { format: 0, args }),
                Reply::Message(map(entries)),
            ]
        })
}

fn map(entries: Vec<MapEntry>) -> Message {
    Message::Map(MapSnapshot {
        name: "@m".to_string(),
        entries,
        failed_updates: 1,
        evicted: true,
        divided_by: Some(2),
    })
}

fn limits() -> Limits {
    Limits {
        duration: Some(Duration::from_secs(5)),
        map_entries: 4096,
        max_map_memory: 64 << 20,
        max_events: 10,
        max_probes: 100,
    }
}

fn map_meta() -> MapMeta {
    MapMeta {
        name: "@m".to_string(),
        key_types: vec!["int".to_string()],
        value: "count()".to_string(),
        kind: "lruhash".to_string(),
        max_entries: 10,
        declared: true,
    }
}

fn started() -> Message {
    Message::Started {
        version: "1".to_string(),
        probes: vec!["kprobe:vfs_read".to_string()],
        maps: vec![map_meta()],
        formats: vec!["%d %s %5x\n".to_string()],
        limits: limits(),
        estimated_map_memory: 4096,
        excluded: vec![Process {
            pid: 1,
            name: b"scry".to_vec(),
        }],
        only: Some(2),
    }
}

fn every_reply() -> Vec<Reply> {
    let text = |s: &str| s.to_string();
    let arg = |name: &str| ProbeArg {
        name: text(name),
        c_type: text("int"),
        ty: text("int"),
    };
    let finished = |reason| Message::Finished {
        reason,
        elapsed: Duration::from_millis(1500),
        lost_events: 1,
        dropped_events: 2,
        cut_loops: 3,
    };
    let messages = [
        Message::Warning {
            code: text("code"),
            message: text("careful"),
        },
        started(),
        Message::Printf {
            format: 0,
            args: vec![Value::Int(-1), Value::Str(b"a".to_vec()), Value::Uint(7)],
        },
        Message::Report {
            report: Report {
                severity: Severity::Error,
                file: text("a.scry"),
                line: 3,
            },
            format: 0,
            args: Vec::new(),
        },
        Message::Detaching { probes: 9 },
        map(Vec::new()),
        Message::Pair(PairStats {
            name: text("read"),
            stopped: true,
            open: 1,
            restarted: 2,
            unmatched: 3,
            dropped: 4,
            too_deep: 5,
        }),
        finished(StopReason::Signal {
            name: text("SIGTERM"),
        }),
        finished(StopReason::CommandExited {
            code: None,
            signal: Some(text("SIGKILL")),
        }),
    ];
    let mut replies = vec![
        Reply::Diagnostic(
            Diagnostic::new(Code::ImportFailed, Span::new(2, 4), "bad".to_string())
                .with_note("a note"),
        ),
        Reply::Plan(Plan {
            params: vec![text("10")],
            pid: Some(4),
            probes: vec![text("kprobe:vfs_read")],
            intervals: vec![Duration::from_secs(1)],
            maps: vec![map_meta()],
            pairs: vec![PairMeta {
                name: text("read"),
                nested: true,
                key_types: vec![text("int")],
                keeps: vec![text("fd")],
                handlers: 2,
                start: vec![text("kprobe:vfs_read")],
                end: vec![text("kretprobe:vfs_read")],
            }],
            limits: limits(),
            estimated_map_memory: 4096,
            cpus: 4,
            target: TargetInfo {
                hostname: text("host"),
                kernel: text("6.12"),
                arch: text("x86_64"),
            },
            hash: text("abcd"),
        }),
        Reply::Probes(vec![ProbeInfo {
            name: text("kprobe:vfs_read"),
            args: Some(vec![arg("fd")]),
            retval: Some(arg("retval")),
        }]),
        Reply::Doctor(vec![DoctorCheck {
            name: text("kernel"),
            status: CheckStatus::Warning,
            detail: text("old"),
        }]),
    ];
    replies.extend(messages.map(Reply::Message));
    replies.push(Reply::Failed {
        code: text("no-root"),
        message: text("not root"),
        diagnosed: false,
    });
    replies
}

// A change to valid input.
#[derive(Debug, Clone)]
enum Damage {
    Set(prop::sample::Index, u8),
    // Numbers near the limits of their type are the likeliest to overflow.
    Number(prop::sample::Index, u64, usize),
    Cut(prop::sample::Index),
    Remove(prop::sample::Index, usize),
    Repeat(prop::sample::Index, usize, usize),
}

fn damage() -> impl Strategy<Value = Damage> {
    let at = any::<prop::sample::Index>;
    let number = prop::sample::select(vec![
        0,
        1,
        i32::MAX as u64,
        u32::MAX.into(),
        i64::MAX as u64,
        i64::MIN as u64,
        u64::MAX,
    ]);
    prop_oneof![
        4 => (at(), any::<u8>()).prop_map(|(at, byte)| Damage::Set(at, byte)),
        2 => (at(), number, prop::sample::select(vec![2usize, 4, 8]))
            .prop_map(|(at, number, size)| Damage::Number(at, number, size)),
        1 => at().prop_map(Damage::Cut),
        1 => (at(), 1..16usize).prop_map(|(at, len)| Damage::Remove(at, len)),
        1 => (at(), 1..16usize, 2..50usize)
            .prop_map(|(at, len, times)| Damage::Repeat(at, len, times)),
    ]
}

fn apply(data: &mut Vec<u8>, damage: &Damage) {
    if data.is_empty() {
        return;
    }
    let len = data.len();
    match damage {
        Damage::Set(at, byte) => data[at.index(len)] = *byte,
        Damage::Number(at, number, size) => {
            let at = at.index(len);
            let size = (*size).min(len - at);
            data[at..at + size].copy_from_slice(&number.to_le_bytes()[..size]);
        }
        Damage::Cut(at) => data.truncate(at.index(len)),
        Damage::Remove(at, count) => {
            let at = at.index(len);
            data.drain(at..(at + count).min(len));
        }
        Damage::Repeat(at, count, times) => {
            let at = at.index(len);
            let end = (at + count).min(len);
            let part = data[at..end].repeat(*times);
            data.splice(at..end, part);
        }
    }
}

// Runs a target on its seeds, and then on damaged copies of them.
fn run(name: &str) {
    let target = TARGETS.iter().find(|t| t.name == name).unwrap();
    let seeds = (target.seeds)();
    assert!(!seeds.is_empty());
    for seed in &seeds {
        (target.run)(seed);
    }
    let inputs = (
        prop::sample::select(seeds),
        prop::collection::vec(damage(), 1..6),
    )
        .prop_map(|(mut data, damages)| {
            damages.iter().for_each(|damage| apply(&mut data, damage));
            data
        });
    let config = ProptestConfig {
        source_file: Some(file!()),
        ..ProptestConfig::default()
    };
    TestRunner::new(config)
        .run(&inputs, |data| {
            (target.run)(&data);
            Ok(())
        })
        .unwrap_or_else(|err| panic!("{name}: {err}"));
}

macro_rules! survives_damage {
    ($($name:ident),* $(,)?) => {
        // In a module, because the targets have the same names.
        mod survives_damage {
            $(#[test]
            fn $name() {
                super::run(stringify!($name));
            })*
        }

        // Every target has a test here, and a file that fuzzes it.
        #[test]
        fn lists_every_target() {
            let tested = [$(stringify!($name)),*];
            let names: Vec<&str> = TARGETS.iter().map(|t| t.name).collect();
            assert_eq!(names, tested);
        }
    };
}

survives_damage!(
    script,
    replies,
    folded,
    btf,
    tracepoint,
    proc_text,
    elf_file,
    host_checks,
    bytecode,
    formats,
    map_entries,
);

// Found by fuzzing: types that C can't have, which once reached code that
// assumed so.
#[test]
fn refuses_types_that_c_cannot_have() {
    let mut b = Builder::new();
    let int = b.int("int", 4, true);
    let array = b.array(int, 4);
    let to_int = b.ptr(int);
    let inner = b.composite("inner", 8, false, &[("a", int, 0, 0)]);
    // Bitfields that aren't integers, and one that is too wide.
    let members = [
        ("p", to_int, 0, 7),
        ("list", array, 0, 7),
        ("s", inner, 0, 7),
        ("wide", int, 3, 255),
    ];
    let outer = b.composite("outer", 64, false, &members);
    // Offsets whose sum doesn't fit.
    let far = b.composite("", 8, false, &[("far", int, u32::MAX, 0)]);
    let farther = b.composite("farther", 8, false, &[("", far, u32::MAX, 0)]);
    let (outer, farther) = (b.ptr(outer), b.ptr(farther));
    let params = [("list", array), ("o", outer), ("f", farther)];
    b.function("f", &params, int);
    let data = b.build();
    btf(&data);
    let host = FuzzedHost {
        btf: Some(Btf::parse(&data).unwrap()),
        format: String::new(),
    };
    for value in [
        "args.list",
        "args.list[0]",
        "args.list[pid]",
        "args.o->p",
        "args.o->p[0]",
        "args.o->list[1]",
        "args.o->s.a",
        "args.o->wide",
        "args.f->far",
    ] {
        let script = format!("fentry:f {{ @[{value}] = count(); }}");
        let source = Source::new("-e", script).unwrap();
        let result = on_script_stack(|| compile_sound(&source, &host).map(|_| ())).unwrap();
        assert!(result.is_err(), "{value}");
    }
}

// Writes the seeds to a directory for each target, for `just fuzz`. This does
// nothing unless `SCRY_FUZZ_SEEDS` says where.
#[test]
fn writes_seeds() {
    let Some(dir) = std::env::var_os("SCRY_FUZZ_SEEDS") else {
        return;
    };
    for target in TARGETS {
        let dir = std::path::Path::new(&dir).join(target.name);
        std::fs::create_dir_all(&dir).unwrap();
        for (i, seed) in (target.seeds)().iter().enumerate() {
            std::fs::write(dir.join(format!("seed-{i}")), seed).unwrap();
        }
    }
}
