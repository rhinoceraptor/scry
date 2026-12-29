//! Hash maps whose values vary in size more than aya's typed maps can
//! follow, through `bpf(2)` directly: the maps of open pair starts, whose
//! values are a start time and up to [`MAX_CAPTURES`] kept values, and maps
//! of strings. Only our own maps are changed, by [`delete`].
//!
//! [`MAX_CAPTURES`]: crate::types::MAX_CAPTURES

use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};

use anyhow::{Result, bail};
use aya::maps::Map;

const BPF_MAP_LOOKUP_ELEM: libc::c_long = 1;
const BPF_MAP_DELETE_ELEM: libc::c_long = 3;
const BPF_MAP_GET_NEXT_KEY: libc::c_long = 4;
const BPF_MAP_LOOKUP_BATCH: libc::c_long = 24;

/// The most entries read from one map, which holds at most
/// `--map-entries` anyway.
const MAX_ENTRIES: usize = 1 << 24;

/// Every entry in a hash map: its key bytes and its value as `u64`s.
pub fn entries(map: &Map, key_size: usize, value_words: usize) -> Result<Vec<(Vec<u8>, Vec<u64>)>> {
    let fd = hash_fd(map)?;
    let mut found = Vec::new();
    let mut key: Option<Vec<u8>> = None;
    loop {
        let mut next = vec![0u8; key_size];
        if !next_key(fd, key.as_deref(), &mut next)? {
            break;
        }
        let mut value = vec![0u64; value_words];
        // An entry deleted since the last call is skipped.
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

/// The value under one key, as `u64`s, or `None` if it isn't there.
pub fn get(map: &Map, key: &[u8], value_words: usize) -> Result<Option<Vec<u64>>> {
    let mut value = vec![0u64; value_words];
    Ok(lookup(hash_fd(map)?, key, &mut value)?.then_some(value))
}

/// Deletes a key. One that is gone already, perhaps deleted by a probe, is
/// no error, but gives false.
pub fn delete(map: &Map, key: &[u8]) -> Result<bool> {
    Ok(call(
        BPF_MAP_DELETE_ELEM,
        &KeyAttr {
            map_fd: hash_fd(map)?.as_raw_fd() as u32,
            pad: 0,
            key: key.as_ptr() as u64,
            out: 0,
            flags: 0,
        },
    )?)
}

fn hash_fd(map: &Map) -> Result<BorrowedFd<'_>> {
    match map {
        Map::HashMap(data)
        | Map::PerCpuHashMap(data)
        | Map::LruHashMap(data)
        | Map::PerCpuLruHashMap(data) => Ok(data.fd().as_fd()),
        _ => bail!("expected a hash map"),
    }
}

/// How many entries [`batch`] asks for at a time. A bucket with more than
/// this is asked for again with more room.
const BATCH: usize = 256;

/// Every entry in a hash map, as [`entries`] gives them, read a bucket at a
/// time with `BPF_MAP_LOOKUP_BATCH` (Linux 5.6), which goes on from a
/// bucket's number rather than from a key that may be gone. `value_words`
/// counts every CPU's part of a per-CPU value.
pub fn batch(map: &Map, key_size: usize, value_words: usize) -> Result<Vec<(Vec<u8>, Vec<u64>)>> {
    let fd = hash_fd(map)?.as_raw_fd() as u32;
    let mut found = Vec::new();
    let mut size = BATCH;
    let mut keys = vec![0u8; size * key_size];
    let mut values = vec![0u64; size * value_words];
    // The bucket to start from, once there is one.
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
        // ENOENT is the end, with the last entries.
        let done = match &error {
            None => false,
            Some(err) => match err.raw_os_error() {
                Some(libc::ENOENT) => true,
                // The next bucket alone has more entries than there's room
                // for.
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

// `union bpf_attr`'s `batch` struct.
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
    // The next key's buffer, or the value's.
    out: u64,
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

// The key after `key`, or the first with `None`. False at the end.
fn next_key(fd: BorrowedFd, key: Option<&[u8]>, next: &mut [u8]) -> io::Result<bool> {
    call(
        BPF_MAP_GET_NEXT_KEY,
        &KeyAttr {
            map_fd: fd.as_raw_fd() as u32,
            pad: 0,
            key: key.map_or(0, |k| k.as_ptr() as u64),
            out: next.as_mut_ptr() as u64,
            flags: 0,
        },
    )
}

// The value for `key`. False if it isn't there.
fn lookup(fd: BorrowedFd, key: &[u8], value: &mut [u64]) -> io::Result<bool> {
    call(
        BPF_MAP_LOOKUP_ELEM,
        &KeyAttr {
            map_fd: fd.as_raw_fd() as u32,
            pad: 0,
            key: key.as_ptr() as u64,
            out: value.as_mut_ptr() as u64,
            flags: 0,
        },
    )
}
