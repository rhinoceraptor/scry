//! Naming the frames of stack traces read from the kernel's stack map.
//!
//! This runs on the traced host when a map is read: kernel addresses are
//! named from `/proc/kallsyms`, and user addresses from the process's
//! memory map and the ELF symbols of the files mapped there.
//!
//! A user stack carries the process ID and an identity of the program the
//! process was running (see [`Image`]), so a PID reused by another process,
//! or a process that has since run another program, isn't named from the
//! wrong memory map. Files are known by device and inode rather than path,
//! since two processes can see different files at one path. When the right
//! map or file can't be found, frames show addresses rather than names that
//! might be wrong.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fs::{File, Metadata};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use aya::maps::Map;

use crate::codegen::lower::{BUILD_ID_FRAME_SIZE, MAX_STACK_DEPTH};

use crate::kallsyms::{Include, KernelSymbols, perf_frame};
use crate::protocol::Value;
use crate::symbols::SymbolTable;
use crate::types::{FrameStyle, Frames};

/// The most processes and files whose symbols are kept while naming, to
/// bound memory.
const MAX_CACHED: usize = 256;

/// The most process images whose memory maps are read while the run goes
/// on.
const MAX_REMEMBERED: usize = 1024;

/// The most of `/proc/PID/stat` read. Real ones are a few hundred bytes.
const MAX_STAT_SIZE: u64 = 4096;

/// The most files whose build IDs are read, looking for one no process
/// still maps.
const MAX_SCANNED: usize = 20_000;

/// A frame's `status` in a `struct bpf_stack_build_id`: past the end, or a
/// file offset under a build ID. Otherwise it is an address, where the
/// kernel couldn't read the build ID.
const BUILD_ID_EMPTY: u32 = 0;
const BUILD_ID_VALID: u32 = 1;

/// Names stack frames, keeping what it reads for the next stack.
pub struct Stacks {
    /// Each stack's frames, under the hash the program gave them.
    map: Map,
    /// Whether user stacks are `bpf_stack_build_id` frames.
    build_ids: bool,
    kernel: RefCell<Option<KernelSymbols>>,
    users: UserSymbols,
}

/// The process a user stack or address came from, as the probe saw it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Image {
    pub pid: u32,
    /// [`identity`] of the process's start time and the address its code
    /// was loaded at, which changes when it runs another program. 0 means
    /// unknown, when the kernel's types lack what the probe reads.
    pub identity: u32,
}

impl Image {
    /// From the word the probe writes after a stack's hash or an address:
    /// the PID in the low half and the identity in the high half.
    pub fn from_word(word: u64) -> Image {
        Image {
            pid: word as u32,
            identity: (word >> 32) as u32,
        }
    }

    // Whether a process seen now, with identity `now`, is this one.
    fn is(&self, now: u32) -> bool {
        self.identity == 0 || self.identity == now
    }
}

/// What the probe computes to tell process images apart, from the start
/// time in clock ticks and the start of the code, as `/proc/PID/stat` gives
/// them (fields 22 and 26). A PID reused by another process differs in the
/// first, and a process that ran another program almost always in the
/// second, since programs load at random addresses.
pub fn identity(start_ticks: u64, start_code: u64) -> u32 {
    (start_ticks ^ start_code ^ (start_code >> 32)) as u32
}

/// Shared symbolization logic for a single address and a user stack.
#[derive(Debug, Default)]
pub(super) struct UserSymbols {
    // Memory maps read while naming, or `None` for images that are gone.
    recent: RefCell<HashMap<Image, Option<Rc<Vec<Mapping>>>>>,
    // Memory maps read while processes were running, which outlive them.
    remembered: RefCell<HashMap<Image, Rc<Vec<Mapping>>>>,
    files: RefCell<HashMap<FileId, Option<SymbolTable>>>,
    // The file with each build ID seen, or `None` if it wasn't found.
    build_ids: RefCell<HashMap<Vec<u8>, Option<Found>>>,
    // Build IDs of the files in the usual places, read the first time one
    // can't be found otherwise.
    scanned: RefCell<Option<HashMap<Vec<u8>, PathBuf>>>,
}

impl Stacks {
    pub fn new(map: Map, build_ids: bool) -> Stacks {
        Stacks {
            map,
            build_ids,
            kernel: RefCell::new(None),
            users: UserSymbols::default(),
        }
    }

    /// The stack a map key holds: the hash of its frames, which has its
    /// top bit set, or else the error that kept it from being read. `shown`
    /// says how many frames it has, and `image` is the process of a user
    /// stack.
    pub fn name(&self, key: u64, shown: Frames, image: Option<Image>) -> Value {
        if key >> 63 == 0 {
            return lost(lost_reason(key));
        }
        let frame_size = if self.build_ids {
            BUILD_ID_FRAME_SIZE
        } else {
            8
        };
        let words = (MAX_STACK_DEPTH * frame_size / 8) as usize;
        let words = match super::raw::get(&self.map, &key.to_le_bytes(), words) {
            Ok(Some(words)) => words,
            Ok(None) => {
                return lost("the stack map was full; --map-entries makes it larger".to_string());
            }
            Err(err) => return lost(format!("couldn't read it from the stack map: {err:#}")),
        };
        let depth = usize::from(shown.depth);
        // Kernel stacks, and user stacks without build IDs, are addresses.
        let ips = || words.iter().copied().take(depth).take_while(|&ip| ip != 0);
        let frames = match image {
            Some(image) if self.build_ids => words
                .chunks(BUILD_ID_FRAME_SIZE as usize / 8)
                .take(depth)
                .map_while(BuildIdFrame::parse)
                .map(|frame| self.users.build_id_frame(image, &frame, shown.style))
                .collect(),
            _ if shown.style == FrameStyle::Raw => ips().map(raw_frame).collect(),
            Some(image) => ips()
                .map(|ip| self.users.styled_frame(image, ip, shown.style))
                .collect(),
            None => {
                let mut kernel = self.kernel.borrow_mut();
                let symbols = kernel.get_or_insert_with(|| KernelSymbols::read(Include::Functions));
                ips()
                    .map(|ip| match shown.style {
                        FrameStyle::Perf => symbols.perf_frame(ip),
                        _ => symbols.frame(ip),
                    })
                    .collect()
            }
        };
        Value::Stack { frames, lost: None }
    }

    /// Reads the memory map of `image` now, if it is still running and
    /// hasn't been read, and the symbols of the files mapped there, so its
    /// stacks can be named after it exits.
    pub fn remember(&self, image: Image) {
        self.users.remember(image);
    }
}

impl UserSymbols {
    fn remember(&self, image: Image) {
        let mappings = {
            let mut remembered = self.remembered.borrow_mut();
            if remembered.len() >= MAX_REMEMBERED || remembered.contains_key(&image) {
                return;
            }
            let Some(mappings) = read_image(image) else {
                return;
            };
            let mappings = Rc::new(mappings);
            remembered.insert(image, Rc::clone(&mappings));
            mappings
        };
        // The process's own view of its files may be gone by the time the
        // stack is named, as when a container exits.
        for mapping in mappings.iter() {
            if let Some(file) = mapping.file {
                self.with_table(image.pid, mapping, file, |_| ());
            }
        }
    }

    // The memory map of `image`: read now if the process is still running
    // that program, else as it was remembered.
    fn mappings(&self, image: Image) -> Option<Rc<Vec<Mapping>>> {
        let mut recent = self.recent.borrow_mut();
        if let Some(found) = recent.get(&image) {
            return found.clone();
        }
        if recent.len() >= MAX_CACHED {
            recent.clear();
        }
        let found = read_image(image)
            .map(Rc::new)
            .or_else(|| self.remembered.borrow().get(&image).cloned());
        recent.insert(image, found.clone());
        found
    }

    /// The function at `ip` and the file it is in, as in
    /// `main+0x10 (/usr/bin/bash)`.
    pub(super) fn frame(&self, image: Image, ip: u64) -> String {
        self.styled_frame(image, ip, FrameStyle::Named)
    }

    fn styled_frame(&self, image: Image, ip: u64, style: FrameStyle) -> String {
        let (name, place) = match style {
            FrameStyle::Raw => return raw_frame(ip),
            FrameStyle::Named | FrameStyle::Perf => self.find(image, ip),
        };
        if style == FrameStyle::Perf {
            return perf_frame(ip, name.as_deref(), place.as_deref());
        }
        let name = name.unwrap_or_else(|| format!("{ip:#x}"));
        match place {
            Some(place) => format!("{name} ({place})"),
            None => name,
        }
    }

    // The function at `ip` and how far in, and the file it is in, or why
    // that isn't known.
    fn find(&self, image: Image, ip: u64) -> (Option<String>, Option<String>) {
        let Some(mappings) = self.mappings(image) else {
            let gone = format!("process {} has exited or run another program", image.pid);
            return (None, Some(gone));
        };
        let Some(mapping) = mappings.iter().find(|m| (m.start..m.end).contains(&ip)) else {
            return (None, None);
        };
        // [vdso], anonymous code and the like have no file.
        let name = mapping.file.and_then(|file| {
            let offset = ip - mapping.start + mapping.offset;
            self.with_table(image.pid, mapping, file, |table| name_at(table, offset))
                .flatten()
        });
        (name, Some(mapping.path.clone()))
    }

    // A frame recorded as a build ID and file offset, named from the file
    // with that build ID, or as an address in the process's map when the
    // kernel couldn't read the build ID. The kernel gives no address with a
    // build ID, so there is none for perf's format to start with.
    fn build_id_frame(&self, image: Image, frame: &BuildIdFrame, style: FrameStyle) -> String {
        if frame.status != BUILD_ID_VALID {
            return self.styled_frame(image, frame.offset, style);
        }
        let found = match style {
            FrameStyle::Raw => None,
            _ => self.find_build_id(image, &frame.build_id),
        };
        let Some((file, path)) = found else {
            return format!(
                "{:#x} (build ID {})",
                frame.offset,
                crate::symbols::hex(&frame.build_id)
            );
        };
        match self
            .with_file(file, &path, |table| name_at(table, frame.offset))
            .flatten()
        {
            Some(name) => format!("{name} ({path})"),
            None => format!("{:#x} ({path})", frame.offset),
        }
    }

    // The file with `build_id`: one already read, else one the process
    // maps, else its debug symbols, else one in the usual places.
    fn find_build_id(&self, image: Image, build_id: &[u8]) -> Option<Found> {
        if let Some(found) = self.build_ids.borrow().get(build_id) {
            return found.clone();
        }
        if let Some(mappings) = self.mappings(image) {
            for mapping in mappings.iter() {
                if let Some(file) = mapping.file {
                    self.with_table(image.pid, mapping, file, |_| ());
                }
            }
            if let Some(found) = self.build_ids.borrow().get(build_id) {
                return found.clone();
            }
        }
        let path = crate::symbols::debug_path(build_id).or_else(|| {
            let mut scanned = self.scanned.borrow_mut();
            let scanned = scanned.get_or_insert_with(scan_build_ids);
            scanned.get(build_id).cloned()
        });
        let found = path.and_then(|path| {
            let file = FileId::of(&std::fs::metadata(&path).ok()?);
            let path = path.to_str()?.to_string();
            let matches = self.with_file(file, &path, |t| t.build_id.as_deref() == Some(build_id));
            matches?.then_some((file, path))
        });
        self.build_ids
            .borrow_mut()
            .insert(build_id.to_vec(), found.clone());
        found
    }

    // Calls `f` with the symbols of the file `mapping` maps, reading them
    // the first time. `None` if they can't be read.
    fn with_table<T>(
        &self,
        pid: u32,
        mapping: &Mapping,
        file: FileId,
        f: impl FnOnce(&SymbolTable) -> T,
    ) -> Option<T> {
        self.cached(file, &mapping.path, || read_symbols(pid, mapping, file), f)
    }

    // The same for a file found by path, read only if it is still `file`.
    fn with_file<T>(
        &self,
        file: FileId,
        path: &str,
        f: impl FnOnce(&SymbolTable) -> T,
    ) -> Option<T> {
        self.cached(file, path, || read_verified(Path::new(path), file), f)
    }

    // Calls `f` with the symbols of `file`, reading them with `read` the
    // first time, and notes the file's build ID, with `path` to show.
    fn cached<T>(
        &self,
        file: FileId,
        path: &str,
        read: impl FnOnce() -> Option<SymbolTable>,
        f: impl FnOnce(&SymbolTable) -> T,
    ) -> Option<T> {
        let mut files = self.files.borrow_mut();
        if files.len() >= MAX_CACHED && !files.contains_key(&file) {
            files.clear();
        }
        let table = files.entry(file).or_insert_with(|| {
            let table = read();
            if let Some(build_id) = table.as_ref().and_then(|t| t.build_id.clone()) {
                let mut build_ids = self.build_ids.borrow_mut();
                if build_ids.len() < MAX_SCANNED {
                    build_ids
                        .entry(build_id)
                        .or_insert_with(|| Some((file, path.to_string())));
                }
            }
            table
        });
        table.as_ref().map(f)
    }
}

/// A file found by build ID, and the path to show for it.
type Found = (FileId, String);

/// A frame of a user stack recorded with `BPF_F_USER_BUILD_ID`.
#[derive(Debug, PartialEq, Eq)]
struct BuildIdFrame {
    status: u32,
    build_id: Vec<u8>,
    /// The file offset, or for a frame without a build ID, the address.
    offset: u64,
}

impl BuildIdFrame {
    // From the four words of a `struct bpf_stack_build_id`, or `None` past
    // the last frame.
    fn parse(words: &[u64]) -> Option<BuildIdFrame> {
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let status = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
        (status != BUILD_ID_EMPTY).then(|| BuildIdFrame {
            status,
            build_id: bytes[4..24].to_vec(),
            offset: u64::from_le_bytes(bytes[24..32].try_into().unwrap()),
        })
    }
}

fn raw_frame(ip: u64) -> String {
    format!("{ip:016x}")
}

// The function at `offset` in the file `table` describes, and how far in.
fn name_at(table: &SymbolTable, offset: u64) -> Option<String> {
    let address = table.address_of_offset(offset)?;
    let function = table.function_at(address)?;
    Some(format!(
        "{}+{:#x}",
        crate::symbols::demangle(&function.name),
        address - function.address
    ))
}

// The build IDs of up to MAX_SCANNED files in the usual places, and where
// each is. The first file with an ID is kept.
fn scan_build_ids() -> HashMap<Vec<u8>, PathBuf> {
    let mut found = HashMap::new();
    for path in crate::symbols::usual_binaries().take(MAX_SCANNED) {
        if let Some(build_id) = crate::symbols::read_build_id(&path) {
            found.entry(build_id).or_insert(path);
        }
    }
    found
}

// The symbols of the file `mapping` maps into process `pid`. The mapping's
// own entry in `map_files` is that file, even in a container or after it
// was deleted, but only while the process runs. Otherwise the path is
// tried, in the process's view of the filesystem and then ours, and used
// only if it leads to the same device and inode.
fn read_symbols(pid: u32, mapping: &Mapping, file: FileId) -> Option<SymbolTable> {
    let mapped = format!(
        "/proc/{pid}/map_files/{:x}-{:x}",
        mapping.start, mapping.end
    );
    if let Ok(open) = File::open(&mapped) {
        // Not checked against the device and inode: on overlayfs the map
        // can show the upper file while this opens the one beneath.
        return SymbolTable::read_open(open, Path::new(&mapping.path)).ok();
    }
    if mapping.path.ends_with(" (deleted)") {
        return None;
    }
    [
        format!("/proc/{pid}/root{}", mapping.path),
        mapping.path.clone(),
    ]
    .iter()
    .find_map(|path| read_verified(Path::new(path), file))
}

// The symbols of the file at `path`, if it is `file`.
fn read_verified(path: &Path, file: FileId) -> Option<SymbolTable> {
    let open = File::open(path).ok()?;
    (FileId::of(&open.metadata().ok()?) == file).then_some(())?;
    SymbolTable::read_open(open, path).ok()
}

fn lost(reason: String) -> Value {
    Value::Stack {
        frames: Vec::new(),
        lost: Some(reason),
    }
}

// Why `bpf_get_stack` gave the error `errno`.
fn lost_reason(errno: u64) -> String {
    match errno {
        14 => "the kernel couldn't walk the stack".to_string(),
        n => format!("bpf_get_stack failed with error {n}"),
    }
}

/// An executable mapping into a process.
#[derive(Debug)]
pub(crate) struct Mapping {
    pub start: u64,
    pub end: u64,
    pub offset: u64,
    /// The file mapped, or `None` for `[vdso]` and anonymous memory.
    pub file: Option<FileId>,
    pub path: String,
}

/// A file, by device and inode, as `/proc/PID/maps` shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct FileId {
    major: u32,
    minor: u32,
    inode: u64,
}

impl FileId {
    pub fn of(metadata: &Metadata) -> FileId {
        // glibc's encoding of `dev_t`, as `major()` and `minor()` read it.
        let dev = metadata.dev();
        FileId {
            major: (((dev >> 32) & 0xffff_f000) | ((dev >> 8) & 0xfff)) as u32,
            minor: (((dev >> 12) & 0xffff_ff00) | (dev & 0xff)) as u32,
            inode: metadata.ino(),
        }
    }
}

// The executable mappings of `image`, if its process is still running that
// program. The identity is read before and after the map, so a program
// started in between isn't taken for it.
fn read_image(image: Image) -> Option<Vec<Mapping>> {
    let before = read_identity(image.pid)?;
    let text = std::fs::read_to_string(format!("/proc/{}/maps", image.pid)).ok()?;
    let after = read_identity(image.pid)?;
    (before == after && image.is(after)).then(|| parse_mappings(&text))
}

// The identity of the program process `pid` is running, from its stat.
fn read_identity(pid: u32) -> Option<u32> {
    use std::io::Read;
    let mut text = String::new();
    File::open(format!("/proc/{pid}/stat"))
        .ok()?
        .take(MAX_STAT_SIZE)
        .read_to_string(&mut text)
        .ok()?;
    parse_identity(&text)
}

fn parse_identity(stat: &str) -> Option<u32> {
    // The command name, in parentheses, can hold spaces and parentheses, so
    // the fields are counted from the last `)`. The state is field 3.
    let fields: Vec<&str> = stat[stat.rfind(')')? + 1..].split_whitespace().collect();
    let field = |n: usize| fields.get(n - 3)?.parse::<u64>().ok();
    Some(identity(field(22)?, field(26)?))
}

pub(crate) fn parse_mappings(text: &str) -> Vec<Mapping> {
    text.lines()
        .filter_map(|line| {
            let mut parts = line.splitn(6, ' ');
            let (start, end) = parts.next()?.split_once('-')?;
            let perms = parts.next()?;
            let offset = parts.next()?;
            let (major, minor) = parts.next()?.split_once(':')?;
            let inode: u64 = parts.next()?.parse().ok()?;
            let path = parts.next().unwrap_or("").trim_start();
            if !perms.contains('x') {
                return None;
            }
            let file = (inode != 0 && path.starts_with('/')).then_some(FileId {
                major: u32::from_str_radix(major, 16).ok()?,
                minor: u32::from_str_radix(minor, 16).ok()?,
                inode,
            });
            Some(Mapping {
                start: u64::from_str_radix(start, 16).ok()?,
                end: u64::from_str_radix(end, 16).ok()?,
                offset: u64::from_str_radix(offset, 16).ok()?,
                file,
                path: path.to_string(),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_executable_mappings() {
        let mappings = parse_mappings(
            "55d0c0a00000-55d0c0a20000 r--p 00000000 08:01 1234    /usr/bin/bash\n\
             55d0c0a20000-55d0c0b00000 r-xp 00020000 fd:1a 1234    /usr/bin/bash\n\
             7f0000000000-7f0000001000 r-xp 00000000 00:00 0 \n\
             7ffd1c5f0000-7ffd1c5f2000 r-xp 00000000 00:00 0       [vdso]\n\
             7ffd1c600000-7ffd1c601000 rw-p 00000000 00:00 0 \n\
             7f1000000000-7f1000010000 r-xp 00001000 08:01 99      /tmp/a b (deleted)\n",
        );
        assert_eq!(mappings.len(), 4);
        assert_eq!(mappings[0].offset, 0x20000);
        assert_eq!(mappings[0].path, "/usr/bin/bash");
        assert_eq!(
            mappings[0].file,
            Some(FileId {
                major: 0xfd,
                minor: 0x1a,
                inode: 1234
            })
        );
        assert_eq!(mappings[1].file, None);
        assert_eq!(mappings[2].path, "[vdso]");
        assert_eq!(mappings[2].file, None);
        assert_eq!(mappings[3].path, "/tmp/a b (deleted)");
        assert_eq!(mappings[3].file.map(|f| f.inode), Some(99));
    }

    #[test]
    fn identifies_process_images() {
        // Fields 22 (start time) and 26 (start code) of a real stat line,
        // with a command name holding a space and a parenthesis.
        let stat = "4242 (a b) c) S 1 4242 4242 0 -1 4194304 100 0 0 0 1 2 0 0 20 0 1 0 \
                    123456 1000000 200 18446744073709551615 94558866530304 94558866600000 \
                    140735000000000 0 0 0 0 0 0 0 0 0 17 3 0 0 0 0 0";
        let start_code = 94558866530304;
        assert_eq!(parse_identity(stat), Some(identity(123456, start_code)));
        assert_eq!(parse_identity("4242 (a) S 1"), None);
        // A PID reused later, or the same process after an exec that loaded
        // the program elsewhere, isn't the same image.
        assert_ne!(identity(123456, start_code), identity(123457, start_code));
        assert_ne!(
            identity(123456, start_code),
            identity(123456, start_code + 0x1000)
        );

        let image = Image::from_word(0xdead_beef_0000_1234);
        assert_eq!(image.pid, 0x1234);
        assert_eq!(image.identity, 0xdead_beef);
        assert!(image.is(0xdead_beef));
        assert!(!image.is(0xdead_bef0));
        assert!(
            Image::from_word(0x1234).is(7),
            "an unknown identity matches"
        );
    }

    #[test]
    fn knows_files_by_device_and_inode() {
        // Our own executable, as the kernel's map shows it.
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
        let exe = std::fs::read_link("/proc/self/exe").unwrap();
        let mapping = parse_mappings(&maps)
            .into_iter()
            .find(|m| Path::new(&m.path) == exe)
            .expect("our executable is mapped");
        let metadata = std::fs::metadata(&exe).unwrap();
        assert_eq!(mapping.file, Some(FileId::of(&metadata)));
    }

    #[test]
    fn refuses_a_different_file_at_the_same_path() {
        // A process in another mount namespace saw a different file at this
        // path. Without its map_files entry, our file must not be used.
        let exe = std::fs::read_link("/proc/self/exe").unwrap();
        let ours = FileId::of(&std::fs::metadata(&exe).unwrap());
        let theirs = FileId {
            inode: ours.inode + 1,
            ..ours
        };
        let mapping = |file| Mapping {
            start: 0,
            end: 0x1000,
            offset: 0,
            file: Some(file),
            path: exe.to_str().unwrap().to_string(),
        };
        // PID 0 has no /proc entry, so only the path can be tried.
        assert!(read_symbols(0, &mapping(ours), ours).is_some());
        assert!(read_symbols(0, &mapping(theirs), theirs).is_none());
        let deleted = Mapping {
            path: format!("{} (deleted)", exe.display()),
            ..mapping(ours)
        };
        assert!(read_symbols(0, &deleted, ours).is_none());
    }

    #[test]
    fn reads_build_id_frames() {
        let mut bytes = Vec::new();
        bytes.extend(1u32.to_le_bytes());
        bytes.extend(0x11..0x25u8);
        bytes.extend(0x1234u64.to_le_bytes());
        let words: Vec<u64> = bytes
            .chunks(8)
            .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
            .collect();
        assert_eq!(
            BuildIdFrame::parse(&words),
            Some(BuildIdFrame {
                status: BUILD_ID_VALID,
                build_id: (0x11..0x25).collect(),
                offset: 0x1234,
            })
        );
        assert_eq!(BuildIdFrame::parse(&[0; 4]), None);
    }

    const NAMED: FrameStyle = FrameStyle::Named;

    #[test]
    fn names_frames_by_build_id() {
        // A file read for a process that has since exited.
        let users = UserSymbols::default();
        let build_id: Vec<u8> = (1..=20).collect();
        let file = FileId {
            major: 8,
            minor: 1,
            inode: 42,
        };
        let mut table = SymbolTable::fake(&[("handle", 0x401000)]);
        table.build_id = Some(build_id.clone());
        users.cached(file, "/usr/bin/app", || Some(table), |_| ());
        let gone = Image {
            pid: 0,
            identity: 1,
        };
        let frame = |status, build_id: &[u8], offset| BuildIdFrame {
            status,
            build_id: build_id.to_vec(),
            offset,
        };
        assert_eq!(
            users.build_id_frame(gone, &frame(BUILD_ID_VALID, &build_id, 0x1008), NAMED),
            "handle+0x8 (/usr/bin/app)"
        );
        // A build ID found nowhere is shown, with the offset.
        let unknown = [0xab; 20];
        assert_eq!(
            users.build_id_frame(gone, &frame(BUILD_ID_VALID, &unknown, 0x10), NAMED),
            format!("0x10 (build ID {})", "ab".repeat(20))
        );
        assert_eq!(
            users.build_id_frame(gone, &frame(2, &[0; 20], 0x1000), FrameStyle::Raw),
            "0000000000001000"
        );
        // Without a build ID, the address is looked up in the process's
        // map, which is gone.
        assert!(
            users
                .build_id_frame(gone, &frame(2, &[0; 20], 0x1000), NAMED)
                .contains("has exited")
        );
    }

    #[test]
    fn shows_frames_in_each_style() {
        let users = UserSymbols::default();
        let image = Image {
            pid: 0,
            identity: 1,
        };
        let file = FileId {
            major: 8,
            minor: 1,
            inode: 42,
        };
        let mapping = |start, file, path: &str| Mapping {
            start,
            end: start + 0x10000,
            offset: 0,
            file,
            path: path.to_string(),
        };
        let mappings = vec![
            mapping(0x10000, Some(file), "/usr/bin/app"),
            mapping(0x90000, None, "[vdso]"),
        ];
        let known = Some(Rc::new(mappings));
        users.recent.borrow_mut().insert(image, known);
        let table = SymbolTable::fake(&[("handle", 0x401000)]);
        users.cached(file, "/usr/bin/app", || Some(table), |_| ());
        for (ip, named, perf) in [
            (
                0x11008,
                "handle+0x8 (/usr/bin/app)",
                "0000000000011008 handle+0x8 (/usr/bin/app)",
            ),
            (
                0x12000,
                "0x12000 (/usr/bin/app)",
                "0000000000012000 [unknown] (/usr/bin/app)",
            ),
            (
                0x90010,
                "0x90010 ([vdso])",
                "0000000000090010 [unknown] ([vdso])",
            ),
            (0x5, "0x5", "0000000000000005 [unknown] ([unknown])"),
        ] {
            assert_eq!(users.frame(image, ip), named);
            assert_eq!(users.styled_frame(image, ip, FrameStyle::Perf), perf);
        }
        assert_eq!(
            users.styled_frame(image, 0x11008, FrameStyle::Raw),
            "0000000000011008"
        );
    }

    #[test]
    fn explains_lost_stacks() {
        assert!(lost_reason(14).contains("couldn't walk"));
        assert!(lost_reason(5).contains("error 5"));
    }
}
