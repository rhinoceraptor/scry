//! Reads and writes maps through `bpf(2)` directly, because the sizes of their
//! keys and values are only known when a script is compiled, and aya's typed
//! maps need them earlier. These are the script's maps, and the maps of open
//! pair starts, whose values are a start time and up to [`MAX_CAPTURES`] kept
//! values. Only [`delete`] and [`replace`] change a map, and only one of our
//! own.
//!
//! [`MAX_CAPTURES`]: crate::types::MAX_CAPTURES

use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};

use anyhow::{Result, bail};
use aya::maps::Map;

const BPF_MAP_LOOKUP_ELEM: libc::c_long = 1;
const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;
const BPF_MAP_DELETE_ELEM: libc::c_long = 3;
const BPF_MAP_GET_NEXT_KEY: libc::c_long = 4;
const BPF_MAP_LOOKUP_BATCH: libc::c_long = 24;

/// Only update a key that is already in the map.
const BPF_EXIST: u64 = 2;

/// The most entries to read from one map. A map can't have more than
/// `--map-entries` in any case.
const MAX_ENTRIES: usize = 1 << 24;

/// Reads every entry in a hash map: the bytes of its key, and its value as
/// `u64`s. For a per-CPU map, `value_words` is the size of all CPUs' values
/// together.
pub fn entries(map: &Map, key_size: usize, value_words: usize) -> Result<Vec<(Vec<u8>, Vec<u64>)>> {
    let fd = map_fd(map)?;
    let mut found = Vec::new();
    let mut key: Option<Vec<u8>> = None;
    loop {
        let mut next = vec![0u8; key_size];
        if !next_key(fd, key.as_deref(), &mut next)? {
            break;
        }
        let mut value = vec![0u64; value_words];
        // Skip an entry that was deleted after the last call.
        if lookup(fd, &next, &mut value)? {
            found.push((next.clone(), value));
        }
        if found.len() >= MAX_ENTRIES {
            break;
        }
        key = Some(next);
    }
    Ok(found)
}

/// Returns the value for one key of a hash map or array as `u64`s, or `None` if
/// the key isn't there. For a per-CPU map, `value_words` is the size of all
/// CPUs' values together.
pub fn get(map: &Map, key: &[u8], value_words: usize) -> Result<Option<Vec<u64>>> {
    let mut value = vec![0u64; value_words];
    Ok(lookup(map_fd(map)?, key, &mut value)?.then_some(value))
}

/// Deletes a key. Returns `false` if the key was already gone, for example
/// because a probe deleted it.
pub fn delete(map: &Map, key: &[u8]) -> Result<bool> {
    Ok(call(
        BPF_MAP_DELETE_ELEM,
        &KeyAttr {
            map_fd: map_fd(map)?.as_raw_fd() as u32,
            pad: 0,
            key: key.as_ptr() as u64,
            value: 0,
            flags: 0,
        },
    )?)
}

/// Replaces the value of a key in a hash map or array. Returns `false` if the
/// key was already gone, and doesn't add it back. For a per-CPU map, `value`
/// has the values of all CPUs in turn.
pub fn replace(map: &Map, key: &[u8], value: &[u64]) -> Result<bool> {
    Ok(call(
        BPF_MAP_UPDATE_ELEM,
        &KeyAttr {
            map_fd: map_fd(map)?.as_raw_fd() as u32,
            pad: 0,
            key: key.as_ptr() as u64,
            value: value.as_ptr() as u64,
            flags: BPF_EXIST,
        },
    )?)
}

fn map_fd(map: &Map) -> Result<BorrowedFd<'_>> {
    match map {
        Map::Array(data)
        | Map::PerCpuArray(data)
        | Map::HashMap(data)
        | Map::PerCpuHashMap(data)
        | Map::LruHashMap(data)
        | Map::PerCpuLruHashMap(data) => Ok(data.fd().as_fd()),
        _ => bail!("expected a hash map or an array"),
    }
}

/// How many entries [`batch`] asks for at a time. If a bucket has more than
/// this, it asks for that bucket again with more room.
const BATCH: usize = 256;

/// Reads every entry in a hash map, in the same form as [`entries`], one
/// bucket at a time. It uses `BPF_MAP_LOOKUP_BATCH` (Linux 5.6), which
/// continues from the number of a bucket instead of from a key that may be
/// gone. For a per-CPU map, `value_words` is the size of all CPUs' values
/// together.
pub fn batch(map: &Map, key_size: usize, value_words: usize) -> Result<Vec<(Vec<u8>, Vec<u64>)>> {
    let fd = map_fd(map)?.as_raw_fd() as u32;
    let mut found = Vec::new();
    let mut size = BATCH;
    let mut keys = vec![0u8; size * key_size];
    let mut values = vec![0u64; size * value_words];
    // The bucket to continue from, after the first call.
    let mut bucket: Option<u32> = None;
    loop {
        let mut next = 0u32;
        let mut attr = BatchAttr {
            in_batch: bucket.as_ref().map_or(0, |b| std::ptr::from_ref(b) as u64),
            out_batch: std::ptr::from_mut(&mut next) as u64,
            keys: keys.as_mut_ptr() as u64,
            values: values.as_mut_ptr() as u64,
            count: size as u32,
            map_fd: fd,
            elem_flags: 0,
            flags: 0,
        };
        // SAFETY: the attribute points to buffers with room for `count` keys
        // and values, which outlive the call, as do both bucket numbers.
        let result = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_MAP_LOOKUP_BATCH,
                std::ptr::from_mut(&mut attr),
                size_of::<BatchAttr>(),
            )
        };
        let error = (result != 0).then(io::Error::last_os_error);
        // ENOENT means that these are the last entries.
        let done = match &error {
            None => false,
            Some(err) => match err.raw_os_error() {
                Some(libc::ENOENT) => true,
                // The next bucket has more entries than there is room for.
                Some(libc::ENOSPC) if size < MAX_ENTRIES => {
                    size *= 2;
                    keys.resize(size * key_size, 0);
                    values.resize(size * value_words, 0);
                    continue;
                }
                _ => return Err(error.expect("just matched").into()),
            },
        };
        let count = (attr.count as usize).min(size);
        found.extend(
            keys.chunks(key_size)
                .zip(values.chunks(value_words))
                .take(count)
                .map(|(key, value)| (key.to_vec(), value.to_vec())),
        );
        if done || found.len() >= MAX_ENTRIES {
            return Ok(found);
        }
        bucket = Some(next);
    }
}

// The `batch` struct in `union bpf_attr`.
#[repr(C)]
struct BatchAttr {
    in_batch: u64,
    out_batch: u64,
    keys: u64,
    values: u64,
    count: u32,
    map_fd: u32,
    elem_flags: u64,
    flags: u64,
}

#[repr(C)]
struct KeyAttr {
    map_fd: u32,
    pad: u32,
    key: u64,
    // The buffer for the next key or for the value, or the value to write.
    value: u64,
    flags: u64,
}

fn call(cmd: libc::c_long, attr: &KeyAttr) -> io::Result<bool> {
    // SAFETY: the attribute points to buffers of the sizes the map was made
    // with, which outlive the call.
    let result = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            cmd,
            attr as *const KeyAttr,
            size_of::<KeyAttr>(),
        )
    };
    if result == 0 {
        return Ok(true);
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ENOENT) {
        return Ok(false);
    }
    Err(err)
}

// Finds the key after `key`, or the first key if `key` is `None`. Returns
// false if there are no more.
fn next_key(fd: BorrowedFd, key: Option<&[u8]>, next: &mut [u8]) -> io::Result<bool> {
    call(
        BPF_MAP_GET_NEXT_KEY,
        &KeyAttr {
            map_fd: fd.as_raw_fd() as u32,
            pad: 0,
            key: key.map_or(0, |k| k.as_ptr() as u64),
            value: next.as_mut_ptr() as u64,
            flags: 0,
        },
    )
}

// Reads the value for `key`. Returns false if the key isn't there.
fn lookup(fd: BorrowedFd, key: &[u8], value: &mut [u64]) -> io::Result<bool> {
    call(
        BPF_MAP_LOOKUP_ELEM,
        &KeyAttr {
            map_fd: fd.as_raw_fd() as u32,
            pad: 0,
            key: key.as_ptr() as u64,
            value: value.as_mut_ptr() as u64,
            flags: 0,
        },
    )
}
