//! What the type checker needs to know about the host being traced.
//!
//! Keeping this behind a trait lets the checker run in unit tests without
//! root, and later lets `check` run against a remote host's answers.

use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::{Mutex, OnceLock};

use crate::btf::{Btf, RAW_TRACEPOINT_PREFIX};
use std::path::{Path, PathBuf};

/// Whether a probe exists on the target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    /// The probe exists. For a tracepoint, this holds its `format` file.
    Found(String),
    Missing,
    /// We couldn't tell, usually because tracefs is only readable by root.
    /// The reason is shown to the user.
    Unknown(String),
}

/// A function of a BPF program that is loaded on the target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BpfFunction {
    /// The program's ID.
    pub program: u32,
    /// The function's type ID in the program's own BTF.
    pub type_id: u32,
    /// The name its BTF gives it. It comes from whoever loaded the program,
    /// but the kernel only accepts a C identifier.
    pub name: String,
}

/// Answers questions about the host being traced.
pub trait Target {
    /// Looks up `tracepoint:category:name`. Callers must only pass names made
    /// of ASCII letters, digits and `_`, because they become path components.
    fn tracepoint(&self, category: &str, name: &str) -> Lookup;

    /// Every tracepoint, as `(category, name)` in name order, or why they
    /// can't be listed.
    fn tracepoints(&self) -> Result<Vec<(String, String)>, String>;

    /// The kernel's types, from BTF, or why they can't be read.
    fn btf(&self) -> Result<&Btf, String> {
        Err("this target has no BTF".to_string())
    }

    /// The file a uprobe names, as a path, and its functions. See
    /// [`crate::symbols::find_binary`].
    fn user_functions(&self, name: &str) -> Result<(PathBuf, crate::symbols::SymbolTable), String> {
        let path = crate::symbols::find_binary(name)?;
        let table = crate::symbols::SymbolTable::read(&path)?;
        Ok((path, table))
    }

    /// The files a uprobe's file names, where it has wildcards. See
    /// [`crate::symbols::find_binaries`].
    fn user_binaries(&self, pattern: &str) -> Result<Vec<PathBuf>, String> {
        crate::symbols::find_binaries(pattern)
    }

    /// The kernel functions that can be traced, in name order, or why they
    /// can't be listed. Kernel modules' functions are included.
    fn kernel_functions(&self) -> Result<Vec<String>, String> {
        let mut names: Vec<String> = self.btf()?.function_names().map(str::to_string).collect();
        names.sort();
        Ok(names)
    }

    /// Whether the kernel has the `bpf_loop` helper (Linux 5.17), so a
    /// loop's body can be verified once, as a callback, and run many
    /// times. Without it, loops are bounded by what the verifier follows.
    fn has_bpf_loop(&self) -> bool {
        false
    }

    /// Whether the kernel has the `bpf_for_each_map_elem` helper (Linux
    /// 5.13), for loops through maps in probes.
    fn has_for_each_map_elem(&self) -> bool {
        self.has_bpf_loop()
    }

    /// Whether kprobe and tracepoint programs can call `bpf_jiffies64`,
    /// for `jiffies`. Linux 5.8 has the helper, but only 5.10 and later let
    /// tracing programs call it.
    fn has_jiffies64(&self) -> bool {
        true
    }

    /// Whether the kernel has the `bpf_d_path` helper (Linux 5.10), for
    /// `path()`.
    fn has_d_path(&self) -> bool {
        true
    }

    /// Whether `fentry` and `fexit` programs can call
    /// `bpf_get_socket_cookie` (Linux 5.12), for `socket_cookie()`.
    fn has_socket_cookie(&self) -> bool {
        true
    }

    /// How many CPUs the kernel could bring online, which is what `ncpus`
    /// is.
    fn possible_cpus(&self) -> Result<u64, String> {
        Ok(4)
    }

    /// The address of a kernel symbol, for `kaddr()`, or why it can't be
    /// given.
    fn kernel_address(&self, symbol: &str) -> Result<u64, String> {
        Err(format!("the kernel has no symbol `{symbol}`"))
    }

    /// How many bytes a kernel function takes, in `module` if one is given,
    /// for `kprobe:FUNCTION+OFFSET`, or why it can't be told.
    fn kernel_function_size(&self, _module: Option<&str>, name: &str) -> Result<u64, String> {
        Err(format!("the kernel has no symbol `{name}`"))
    }

    /// Refuses an address in `binary`, whose functions are in `table`,
    /// unless an instruction starts there. See [`crate::instructions`].
    fn check_instruction(
        &self,
        binary: &Path,
        table: &crate::symbols::SymbolTable,
        address: u64,
    ) -> Result<(), String> {
        crate::instructions::check(&crate::symbols::read_elf(binary)?, table, address)
    }

    /// The address of a symbol of `binary`, for `uaddr()`, or why it can't
    /// be given. One that isn't loaded at a fixed address has one only in
    /// `process`.
    fn user_address(
        &self,
        binary: &Path,
        symbol: &str,
        process: Option<u32>,
    ) -> Result<u64, String> {
        crate::addresses::of_symbol(binary, symbol, process)
    }

    /// The ID of the cgroup at `path`, for `cgroupid()`, or why it can't be
    /// given.
    fn cgroup_id(&self, path: &str) -> Result<u64, String> {
        Err(format!("{path} doesn't exist"))
    }

    /// The kernel module a function is in, if it isn't in the kernel
    /// itself. A module's name is made of ASCII letters, digits, `_` and
    /// `-`.
    fn function_module(&self, _function: &str) -> Option<String> {
        None
    }

    /// The traceable functions of a kernel module, or of the kernel itself
    /// if it is [`KERNEL`], in name order, or why they can't be listed.
    fn functions_in(&self, _module: &str) -> Result<Vec<String>, String> {
        Err("this target can't list a module's functions".to_string())
    }

    /// The functions of loaded BPF programs that `fentry:bpf:NAME` can
    /// attach to, or why they can't be listed.
    fn bpf_functions(&self) -> Result<Vec<BpfFunction>, String> {
        Err("this target can't list BPF programs".to_string())
    }

    /// A kernel module's types: its split BTF, going on from the kernel's.
    fn module_btf(&self, module: &str) -> Result<&Btf, String> {
        Err(format!("this target has no BTF for module `{module}`"))
    }

    /// Every tracepoint a raw tracepoint probe can attach to, in name order,
    /// with its module if it is in one, or why they can't be listed.
    fn raw_tracepoints(&self) -> Result<Vec<(String, Option<String>)>, String> {
        let names = self.btf()?.raw_tracepoint_names();
        let mut names: Vec<_> = names.map(|name| (name.to_string(), None)).collect();
        names.sort();
        Ok(names)
    }

    /// The types describing the tracepoint `name`, from the kernel's BTF or
    /// a module's, and the module, if it is in one. `None` if there is no
    /// such tracepoint.
    fn raw_tracepoint_btf(&self, name: &str) -> Result<Option<(&Btf, Option<String>)>, String> {
        let btf = self.btf()?;
        Ok(btf.raw_tracepoint_id(name).map(|_| (btf, None)))
    }

    /// The types describing a kernel function, from the kernel's BTF or
    /// its module's, and the module, if it is in one.
    fn function_btf(&self, function: &str) -> Result<(&Btf, Option<String>), String> {
        let btf = self.btf()?;
        if btf.function(function).is_some() {
            return Ok((btf, None));
        }
        let Some(module) = self.function_module(function) else {
            return Err(format!("its BTF doesn't describe `{function}`"));
        };
        let btf = self.module_btf(&module)?;
        if btf.function(function).is_none() {
            return Err(format!(
                "module `{module}`'s BTF doesn't describe `{function}`"
            ));
        }
        Ok((btf, Some(module)))
    }
}

/// What a probe calls the kernel itself where it could name a module, as in
/// `fentry:vmlinux:vfs_read`.
pub const KERNEL: &str = "vmlinux";

/// What a probe says where it could name a module, to trace a BPF program
/// instead, as in `fentry:bpf:NAME`.
pub const BPF: &str = "bpf";

/// Where the kernel's own BTF and its modules' are.
pub const BTF_DIR: &str = "/sys/kernel/btf";

/// The machine we're running on, read through tracefs.
pub struct LocalTarget;

/// The largest format file we read. Real ones are a few KiB.
const MAX_FORMAT_SIZE: u64 = 64 << 10;

/// Where tracefs is usually mounted, newest location first.
pub const TRACEFS_EVENTS: [&str; 2] = [
    "/sys/kernel/tracing/events",
    "/sys/kernel/debug/tracing/events",
];

impl Target for LocalTarget {
    fn tracepoint(&self, category: &str, name: &str) -> Lookup {
        tracepoint_in(TRACEFS_EVENTS.iter().map(PathBuf::from), category, name)
    }

    // By the kernel's version. A distribution kernel with the helper
    // backported is taken to lack it, which only means shorter loops.
    fn has_bpf_loop(&self) -> bool {
        crate::remote::preflight::kernel_version(&crate::doctor::kernel_release())
            .is_some_and(|version| version >= (5, 17))
    }

    fn has_for_each_map_elem(&self) -> bool {
        crate::remote::preflight::kernel_version(&crate::doctor::kernel_release())
            .is_some_and(|version| version >= (5, 13))
    }

    fn btf(&self) -> Result<&Btf, String> {
        local_vmlinux()
    }

    fn has_jiffies64(&self) -> bool {
        crate::remote::preflight::kernel_version(&crate::doctor::kernel_release())
            .is_some_and(|version| version >= (5, 10))
    }

    fn has_d_path(&self) -> bool {
        crate::remote::preflight::kernel_version(&crate::doctor::kernel_release())
            .is_some_and(|version| version >= (5, 10))
    }

    fn has_socket_cookie(&self) -> bool {
        crate::remote::preflight::kernel_version(&crate::doctor::kernel_release())
            .is_some_and(|version| version >= (5, 12))
    }

    fn possible_cpus(&self) -> Result<u64, String> {
        aya::util::nr_cpus()
            .map(|cpus| u64::from(cpus.get()))
            .map_err(|(path, err)| format!("can't read {path}: {err}"))
    }

    fn kernel_address(&self, symbol: &str) -> Result<u64, String> {
        crate::kallsyms::address_of(symbol)
    }

    fn kernel_function_size(&self, module: Option<&str>, name: &str) -> Result<u64, String> {
        crate::kallsyms::function_size(module, name)
    }

    fn cgroup_id(&self, path: &str) -> Result<u64, String> {
        crate::cgroups::Cgroups::open()?.id(path)
    }

    // The functions BTF describes. When tracefs can be read, only those
    // that ftrace can trace too: the others are `notrace`, or inlined
    // everywhere, and attaching to them fails. Modules' functions come
    // from tracefs too, for modules with BTF.
    fn kernel_functions(&self) -> Result<Vec<String>, String> {
        let btf = self.btf()?;
        let mut names: Vec<String> = match traceable_functions() {
            Some(traceable) => {
                let kernel: HashSet<&str> = traceable
                    .iter()
                    .filter(|(_, module)| module.is_none())
                    .map(|(name, _)| name.as_str())
                    .collect();
                let mut names: Vec<String> = btf
                    .function_names()
                    .filter(|n| kernel.contains(n))
                    .map(str::to_string)
                    .collect();
                let mut with_btf: HashMap<&str, bool> = HashMap::new();
                for (name, module) in traceable {
                    let Some(module) = module.as_deref() else {
                        continue;
                    };
                    if *with_btf
                        .entry(module)
                        .or_insert_with(|| has_module_btf(module))
                    {
                        names.push(name.clone());
                    }
                }
                names
            }
            None => btf.function_names().map(str::to_string).collect(),
        };
        names.sort();
        names.dedup();
        Ok(names)
    }

    fn function_module(&self, function: &str) -> Option<String> {
        static MODULES: OnceLock<HashMap<String, String>> = OnceLock::new();
        MODULES
            .get_or_init(|| {
                let mut modules = HashMap::new();
                for (name, module) in traceable_functions().unwrap_or_default() {
                    if let Some(module) = module {
                        // A name in two modules: the first is kept.
                        modules
                            .entry(name.clone())
                            .or_insert_with(|| module.clone());
                    }
                }
                modules
            })
            .get(function)
            .cloned()
    }

    fn functions_in(&self, module: &str) -> Result<Vec<String>, String> {
        let traceable = traceable_functions().ok_or(
            "can't read available_filter_functions in tracefs, which says what module each function is in (run as root)",
        )?;
        let module = Some(module).filter(|m| *m != KERNEL);
        let mut names: Vec<String> = traceable
            .iter()
            .filter(|(_, m)| m.as_deref() == module)
            .map(|(name, _)| name.clone())
            .collect();
        names.sort();
        names.dedup();
        Ok(names)
    }

    fn bpf_functions(&self) -> Result<Vec<BpfFunction>, String> {
        crate::runtime::programs::functions()
    }

    // Each module's BTF is read once and kept for the life of the process,
    // like the kernel's: it refers to the kernel's for everything but the
    // module's own types.
    fn module_btf(&self, module: &str) -> Result<&Btf, String> {
        static MODULES: Mutex<Option<HashMap<String, &'static Btf>>> = Mutex::new(None);
        if !is_module_name(module) || module == KERNEL {
            return Err(format!("`{module}` isn't a kernel module's name"));
        }
        let base = local_vmlinux()?;
        let mut modules = MODULES.lock().unwrap_or_else(|e| e.into_inner());
        let modules = modules.get_or_insert_with(HashMap::new);
        if let Some(btf) = modules.get(module) {
            return Ok(btf);
        }
        let path = Path::new(BTF_DIR).join(module);
        let data = std::fs::read(&path).map_err(|err| match err.kind() {
            io::ErrorKind::NotFound => format!(
                "module `{module}` has no BTF on this host ({} is missing; it needs a kernel built with CONFIG_DEBUG_INFO_BTF_MODULES)",
                path.display()
            ),
            _ => describe(&path, &err),
        })?;
        let btf = Btf::parse_split(&data, base)
            .map_err(|err| format!("can't read {}: {err}", path.display()))?;
        let btf: &'static Btf = Box::leak(Box::new(btf));
        modules.insert(module.to_string(), btf);
        Ok(btf)
    }

    fn raw_tracepoints(&self) -> Result<Vec<(String, Option<String>)>, String> {
        let names = self.btf()?.raw_tracepoint_names();
        let mut found: Vec<_> = names.map(|name| (name.to_string(), None)).collect();
        for module in modules_naming(&format!("\0{RAW_TRACEPOINT_PREFIX}")) {
            // One unloaded since it was listed is left out.
            let Ok(btf) = self.module_btf(&module) else {
                continue;
            };
            let names = btf.raw_tracepoint_names();
            found.extend(names.map(|name| (name.to_string(), Some(module.clone()))));
        }
        found.sort();
        Ok(found)
    }

    fn raw_tracepoint_btf(&self, name: &str) -> Result<Option<(&Btf, Option<String>)>, String> {
        let btf = self.btf()?;
        if btf.raw_tracepoint_id(name).is_some() {
            return Ok(Some((btf, None)));
        }
        for module in modules_naming(&format!("\0{RAW_TRACEPOINT_PREFIX}{name}\0")) {
            let btf = self.module_btf(&module)?;
            if btf.raw_tracepoint_id(name).is_some() {
                return Ok(Some((btf, Some(module))));
            }
        }
        Ok(None)
    }

    fn tracepoints(&self) -> Result<Vec<(String, String)>, String> {
        let events = events_dir()?;
        let mut found = Vec::new();
        for category in sorted_dirs(&events).map_err(|err| describe(&events, &err))? {
            let Ok(names) = sorted_dirs(&events.join(&category)) else {
                continue;
            };
            found.extend(names.into_iter().map(|name| (category.clone(), name)));
        }
        Ok(found)
    }
}

// This machine's kernel types, read once.
fn local_vmlinux() -> Result<&'static Btf, String> {
    static VMLINUX: OnceLock<Result<Btf, String>> = OnceLock::new();
    VMLINUX
        .get_or_init(|| Btf::vmlinux().map_err(|err| err.to_string()))
        .as_ref()
        .map_err(Clone::clone)
}

// A function's name, and its module if it is in one.
type TraceableFunction = (String, Option<String>);

// The functions ftrace can trace, each with its module if it is in one,
// or `None` if tracefs can't be read. Read once: a kernel has tens of
// thousands.
fn traceable_functions() -> Option<&'static [TraceableFunction]> {
    static FUNCTIONS: OnceLock<Option<Vec<TraceableFunction>>> = OnceLock::new();
    FUNCTIONS
        .get_or_init(|| {
            let list = TRACEFS_EVENTS.iter().find_map(|events| {
                let path = Path::new(events).with_file_name("available_filter_functions");
                std::fs::read_to_string(path).ok()
            })?;
            Some(parse_filter_functions(&list))
        })
        .as_deref()
}

// Lines of `available_filter_functions`: `NAME`, or `NAME [MODULE]` for a
// module's function. Names that aren't plain identifiers are skipped.
fn parse_filter_functions(list: &str) -> Vec<TraceableFunction> {
    list.lines()
        .filter_map(|line| {
            let (name, module) = match line.split_once(' ') {
                None => (line, None),
                Some((name, rest)) => {
                    let module = rest.strip_prefix('[')?.strip_suffix(']')?;
                    (name, Some(module))
                }
            };
            let plain = name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.');
            if name.is_empty() || !plain || module.is_some_and(|m| !is_module_name(m)) {
                return None;
            }
            Some((name.to_string(), module.map(str::to_string)))
        })
        .collect()
}

/// Whether `name` could be a kernel module's, and so is safe as a path
/// component.
pub fn is_module_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

// Whether a module has BTF, which its functions' arguments need.
fn has_module_btf(module: &str) -> bool {
    is_module_name(module) && Path::new(BTF_DIR).join(module).exists()
}

// The modules whose BTF has `text` in it, in name order. Reading a module's
// BTF into types costs far more than this, and few modules have tracepoints.
fn modules_naming(text: &str) -> Vec<String> {
    let Ok(dir) = std::fs::read_dir(BTF_DIR) else {
        return Vec::new();
    };
    let mut modules: Vec<String> = dir
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| name != KERNEL && is_module_name(name))
        .filter(|name| {
            std::fs::read(Path::new(BTF_DIR).join(name))
                .is_ok_and(|data| contains(&data, text.as_bytes()))
        })
        .collect();
    modules.sort();
    modules
}

fn contains(data: &[u8], text: &[u8]) -> bool {
    data.windows(text.len()).any(|window| window == text)
}

// The first tracefs events directory we can read.
fn events_dir() -> Result<PathBuf, String> {
    let mut first_error = None;
    for dir in TRACEFS_EVENTS.iter().map(PathBuf::from) {
        match std::fs::read_dir(&dir) {
            Ok(_) => return Ok(dir),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                first_error.get_or_insert_with(|| describe(&dir, &err));
            }
        }
    }
    Err(first_error.unwrap_or_else(|| "tracefs isn't mounted".to_string()))
}

// The subdirectories of `dir` with plain names, sorted.
fn sorted_dirs(dir: &Path) -> io::Result<Vec<String>> {
    let mut names: Vec<String> = std::fs::read_dir(dir)?
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| is_tracefs_name(name))
        .collect();
    names.sort();
    Ok(names)
}

// Reads `<events>/<category>/<name>/format` from the first tracefs events
// directory we can read.
fn tracepoint_in(
    events_dirs: impl IntoIterator<Item = PathBuf>,
    category: &str,
    name: &str,
) -> Lookup {
    assert!(
        is_tracefs_name(category) && is_tracefs_name(name),
        "unvalidated tracepoint name {category:?}:{name:?}"
    );
    let mut first_error = None;
    for events in events_dirs {
        match events.metadata() {
            Ok(_) => {
                let format = events.join(category).join(name).join("format");
                return match read_format(&format) {
                    Ok(text) => Lookup::Found(text),
                    Err(err) if err.kind() == io::ErrorKind::NotFound => Lookup::Missing,
                    Err(err) => Lookup::Unknown(describe(&format, &err)),
                };
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                first_error.get_or_insert_with(|| describe(&events, &err));
            }
        }
    }
    Lookup::Unknown(first_error.unwrap_or_else(|| "tracefs isn't mounted".to_string()))
}

/// Reads a tracepoint's format file, up to `MAX_FORMAT_SIZE`.
pub fn read_format(path: &Path) -> io::Result<String> {
    use std::io::Read;
    let mut text = String::new();
    std::fs::File::open(path)?
        .take(MAX_FORMAT_SIZE)
        .read_to_string(&mut text)?;
    Ok(text)
}

/// Describes a failure to read `path`, suggesting root when that's why.
pub fn describe(path: &Path, err: &io::Error) -> String {
    if err.kind() == io::ErrorKind::PermissionDenied {
        format!(
            "can't read {}: permission denied (run as root)",
            path.display()
        )
    } else {
        format!("can't read {}: {err}", path.display())
    }
}

/// Whether `part` is safe to use as a tracefs path component: non-empty
/// ASCII letters, digits and `_`, so never `.` or `..`.
pub fn is_tracefs_name(part: &str) -> bool {
    !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// A target for tests where every tracepoint exists, with the same
/// arguments: `int a`, `unsigned char b`, `short c`, `char name[13]`,
/// `const char *path` and `long big`.
#[cfg(test)]
pub struct EveryTracepoint;

#[cfg(test)]
impl Target for EveryTracepoint {
    fn tracepoint(&self, _: &str, _: &str) -> Lookup {
        Lookup::Found(
            "format:
\tfield:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;
\tfield:int a;\toffset:8;\tsize:4;\tsigned:1;
\tfield:unsigned char b;\toffset:12;\tsize:1;\tsigned:0;
\tfield:short c;\toffset:14;\tsize:2;\tsigned:1;
\tfield:char name[13];\toffset:16;\tsize:13;\tsigned:0;
\tfield:const char * path;\toffset:32;\tsize:8;\tsigned:0;
\tfield:long big;\toffset:40;\tsize:8;\tsigned:1;
"
            .to_string(),
        )
    }

    fn tracepoints(&self) -> Result<Vec<(String, String)>, String> {
        Ok([("a", "b"), ("a", "c"), ("other", "b")]
            .map(|(c, n)| (c.to_string(), n.to_string()))
            .to_vec())
    }
}

/// A few kernel functions and structs, with types as Linux has them,
/// shortened.
#[cfg(test)]
pub fn fake_btf() -> &'static crate::btf::Btf {
    static BTF: std::sync::OnceLock<crate::btf::Btf> = std::sync::OnceLock::new();
    BTF.get_or_init(build_fake_btf)
}

#[cfg(test)]
fn build_fake_btf() -> crate::btf::Btf {
    let mut b = crate::btf::builder::Builder::new();
    let int = b.int("int", 4, true);
    let long = b.int("long", 8, true);
    let ulong = b.int("long unsigned int", 8, false);
    let char = b.int("char", 1, true);
    let bool = b.int("_Bool", 1, false);
    let size_t = b.typedef("size_t", ulong);
    let ssize_t = b.typedef("ssize_t", long);
    let loff_t = b.typedef("loff_t", long);
    let u32_ = b.int("unsigned int", 4, false);
    let u16_ = b.int("unsigned short", 2, false);
    let u64_ = b.int("long long unsigned int", 8, false);
    let uchar = b.int("unsigned char", 1, false);
    let uchar_ptr = b.ptr(uchar);
    let cchar_ptr = b.ptr(uchar_ptr);
    let _ = cchar_ptr;
    // struct qstr { union { struct { u32 hash; u32 len; }; u64 hash_len; };
    //               const unsigned char *name; }
    let hash_len = b.composite("", 8, false, &[("hash", u32_, 0, 0), ("len", u32_, 32, 0)]);
    let anon = b.composite(
        "",
        8,
        true,
        &[("", hash_len, 0, 0), ("hash_len", u64_, 0, 0)],
    );
    let qstr = b.composite(
        "qstr",
        16,
        false,
        &[("", anon, 0, 0), ("name", uchar_ptr, 64, 0)],
    );
    let iname = b.array(uchar, 32);
    let dentry = b.composite(
        "dentry",
        96,
        false,
        &[
            ("d_flags", u32_, 0, 0),
            ("d_name", qstr, 256, 0),
            ("d_iname", iname, 448, 0),
        ],
    );
    let dentry_ptr = b.ptr(dentry);
    let vfsmount = b.fwd("vfsmount");
    let vfsmount_ptr = b.ptr(vfsmount);
    let path = b.composite(
        "path",
        16,
        false,
        &[("mnt", vfsmount_ptr, 0, 0), ("dentry", dentry_ptr, 64, 0)],
    );
    let inode = b.composite(
        "inode",
        72,
        false,
        &[("i_mode", u16_, 0, 0), ("i_ino", ulong, 512, 0)],
    );
    let inode_ptr = b.ptr(inode);
    let ops = b.fwd("file_operations");
    let ops_ptr = b.ptr(ops);
    let file = b.composite(
        "file",
        48,
        false,
        &[
            ("f_flags", int, 0, 0),
            ("f_path", path, 64, 0),
            ("f_inode", inode_ptr, 192, 0),
            ("f_op", ops_ptr, 256, 0),
            ("f_mode", u32_, 320, 3),
            ("f_sbits", int, 323, 6),
        ],
    );
    let file_ptr = b.ptr(file);
    b.function("get_file", &[("fd", int)], file_ptr);
    let char_ptr = b.ptr(char);
    let loff_ptr = b.ptr(loff_t);
    let rw = [
        ("file", file_ptr),
        ("buf", char_ptr),
        ("count", size_t),
        ("pos", loff_ptr),
    ];
    b.function("vfs_read", &rw, ssize_t);
    b.function("vfs_write", &rw, ssize_t);
    let path_ptr = b.ptr(path);
    b.function(
        "dentry_open",
        &[("path", path_ptr), ("flags", int)],
        file_ptr,
    );
    b.function("do_exit", &[("code", long)], 0);
    let many: Vec<(&str, u32)> = ["a", "b", "c", "d", "e", "f", "g", "h", "i"]
        .iter()
        .map(|n| (*n, int))
        .collect();
    b.function("many_args", &many, int);
    let ts = b.composite(
        "timespec64",
        16,
        false,
        &[("tv_sec", long, 0, 0), ("tv_nsec", long, 64, 0)],
    );
    b.function("by_value", &[("ts", ts)], bool);
    b.function("unnamed", &[("", int)], int);
    // task_struct points to itself, so its pointer comes first.
    let pid_t = b.typedef("pid_t", int);
    let comm = b.array(char, 16);
    let task_ptr = b.next_id() + 1;
    let task_ptr = b.ptr(task_ptr);
    b.composite(
        "task_struct",
        40,
        false,
        &[
            ("pid", pid_t, 0, 0),
            ("tgid", pid_t, 32, 0),
            ("real_parent", task_ptr, 64, 0),
            ("comm", comm, 128, 0),
            ("group_leader", task_ptr, 256, 0),
        ],
    );
    let state = b.enum_with("state", 4, &[("STATE_ON", 1), ("STATE_OFF", 2)]);
    b.function("set_state", &[("to", state)], int);
    b.raw_tracepoint(
        "sched_switch",
        &[
            ("preempt", bool),
            ("prev", task_ptr),
            ("next", task_ptr),
            ("prev_state", u32_),
        ],
    );
    b.raw_tracepoint("sched_wakeup", &[("p", task_ptr)]);
    let vma = b.composite(
        "vm_area_struct",
        24,
        false,
        &[
            ("vm_start", ulong, 0, 0),
            ("vm_end", ulong, 64, 0),
            ("vm_file", file_ptr, 128, 0),
        ],
    );
    let vma_ptr = b.ptr(vma);
    let meta = b.ptr(0);
    let task = [("meta", meta, 0, 0), ("task", task_ptr, 64, 0)];
    b.composite("bpf_iter__task", 16, false, &task);
    let file = [("fd", u32_, 128, 0), ("file", file_ptr, 192, 0)];
    b.composite(
        "bpf_iter__task_file",
        32,
        false,
        &[&task[..], &file].concat(),
    );
    let vma = [("vma", vma_ptr, 128, 0)];
    b.composite("bpf_iter__task_vma", 24, false, &[&task[..], &vma].concat());
    // A `struct tcp_sock` starts with a `struct sock`, and that with a
    // `struct sock_common`.
    let sock_common = b.composite("sock_common", 16, false, &[("skc_cookie", u64_, 64, 0)]);
    let sock = b.composite("sock", 24, false, &[("__sk_common", sock_common, 0, 0)]);
    let sock_ptr = b.ptr(sock);
    let tcp_sock = b.composite("tcp_sock", 32, false, &[("sk", sock, 0, 0)]);
    let tcp_sock_ptr = b.ptr(tcp_sock);
    let socket = b.composite("socket", 32, false, &[("sk", sock_ptr, 192, 0)]);
    let socket_ptr = b.ptr(socket);
    let sk_buff = b.composite("sk_buff", 32, false, &[("sk", sock_ptr, 192, 0)]);
    let sk_buff_ptr = b.ptr(sk_buff);
    b.function("tcp_sendmsg", &[("sk", sock_ptr), ("size", size_t)], int);
    b.function("tcp_push", &[("size", size_t), ("tp", tcp_sock_ptr)], 0);
    b.function("inet_sendmsg", &[("sock", socket_ptr)], int);
    b.function("kfree_skb", &[("skb", sk_buff_ptr)], 0);
    b.function("inet_csk_accept", &[("sk", sock_ptr)], sock_ptr);
    crate::btf::Btf::parse(&b.build()).unwrap()
}

/// [`EveryTracepoint`] with [`fake_btf`]'s kernel functions and structs,
/// and `bpf_loop` if asked for.
#[cfg(test)]
pub struct FakeKernel {
    pub bpf_loop: bool,
}

#[cfg(test)]
impl Target for FakeKernel {
    fn tracepoint(&self, category: &str, name: &str) -> Lookup {
        EveryTracepoint.tracepoint(category, name)
    }

    fn tracepoints(&self) -> Result<Vec<(String, String)>, String> {
        EveryTracepoint.tracepoints()
    }

    fn btf(&self) -> Result<&Btf, String> {
        Ok(fake_btf())
    }

    fn has_bpf_loop(&self) -> bool {
        self.bpf_loop
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn parses_filter_functions() {
        let list = "vfs_read\nnf_conntrack_in [nf_conntrack]\next4_.cold [ext4]\n\
                    bad [mod/x]\n__ftrace_invalid_address___48\nweird name\n";
        assert_eq!(
            super::parse_filter_functions(list),
            [
                ("vfs_read".to_string(), None),
                (
                    "nf_conntrack_in".to_string(),
                    Some("nf_conntrack".to_string())
                ),
                ("ext4_.cold".to_string(), Some("ext4".to_string())),
                ("__ftrace_invalid_address___48".to_string(), None),
            ]
        );
    }

    use std::fs;

    use super::*;

    fn fake_tracefs(test: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("scry-{test}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let dir = root.join("events/raw_syscalls/sys_enter");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("format"), "name: sys_enter\n").unwrap();
        root
    }

    #[test]
    fn finds_tracepoints_in_the_first_mounted_tracefs() {
        let root = fake_tracefs("found");
        let dirs = || [root.join("missing/events"), root.join("events")];
        assert_eq!(
            tracepoint_in(dirs(), "raw_syscalls", "sys_enter"),
            Lookup::Found("name: sys_enter\n".to_string())
        );
        assert_eq!(
            tracepoint_in(dirs(), "raw_syscalls", "nope"),
            Lookup::Missing
        );
        assert_eq!(tracepoint_in(dirs(), "nope", "sys_enter"), Lookup::Missing);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn reports_a_missing_tracefs() {
        let lookup = tracepoint_in([PathBuf::from("/nonexistent/events")], "a", "b");
        assert_eq!(lookup, Lookup::Unknown("tracefs isn't mounted".to_string()));
    }

    #[test]
    fn only_accepts_plain_names() {
        assert!(is_tracefs_name("sys_enter"));
        assert!(is_tracefs_name("9p"));
        for bad in ["", ".", "..", "a/b", "a.b", "a*", "a-b"] {
            assert!(!is_tracefs_name(bad), "{bad:?}");
        }
    }

    #[test]
    #[should_panic(expected = "unvalidated tracepoint name")]
    fn refuses_unvalidated_names() {
        tracepoint_in([PathBuf::from("/nonexistent")], "..", "x");
    }
}
