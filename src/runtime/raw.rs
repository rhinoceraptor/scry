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
/// no error.
pub fn delete(map: &Map, key: &[u8]) -> Result<()> {
    call(
        BPF_MAP_DELETE_ELEM,
        &KeyAttr {
            map_fd: hash_fd(map)?.as_raw_fd() as u32,
            pad: 0,
            key: key.as_ptr() as u64,
            out: 0,
            flags: 0,
        },
    )?;
    Ok(())
}

fn hash_fd(map: &Map) -> Result<BorrowedFd<'_>> {
    let Map::HashMap(data) = map else {
        bail!("expected a hash map");
    };
    Ok(data.fd().as_fd())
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
