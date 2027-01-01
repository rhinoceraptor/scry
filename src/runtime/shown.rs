//! Converts [`Type::Formatted`] values to text. For example, user IDs become
//! names, IPv4 addresses are written in dotted form, times are formatted by
//! `strftime()`, the values of kernel enums become their names, and kernel
//! addresses become symbols. This happens on the traced host, so user names
//! come from its `/etc/passwd`, and times from its clock and time zone.
//!
//! [`Type::Formatted`]: crate::types::Type::Formatted

use std::cell::{OnceCell, RefCell};
use std::collections::HashMap;
use std::io::Read;

use crate::cgroups::Cgroups;
use crate::kallsyms::{Include, KernelSymbols};
use crate::protocol::Value;
use crate::timefmt::{self, Moment};
use crate::types::{EnumNames, Formatted};

/// How much of `/etc/passwd` is read at most.
const MAX_PASSWD_BYTES: u64 = 4 << 20;

/// The most cgroup paths to keep.
const MAX_CGROUPS: usize = 10_000;

#[derive(Debug, Default)]
pub struct Shown {
    pub(super) symbols: super::stacks::UserSymbols,
    time_formats: Vec<String>,
    enums: Vec<EnumNames>,
    /// The difference between nanoseconds since the Unix epoch and a
    /// `CLOCK_MONOTONIC` time, such as `nsecs`.
    wall_offset: i128,
    /// User names by ID, read the first time one is needed.
    users: OnceCell<HashMap<u32, Vec<u8>>>,
    /// The kernel's symbols, read the first time one is needed.
    kernel: OnceCell<KernelSymbols>,
    /// The cgroup hierarchy, opened the first time it is needed. `None` if
    /// there isn't one.
    cgroups: OnceCell<Option<Cgroups>>,
    /// The paths of cgroups by ID, which are kept even after a cgroup is gone.
    /// The kernel doesn't reuse the IDs.
    cgroup_paths: RefCell<HashMap<u64, Vec<u8>>>,
}

impl Shown {
    pub fn new(time_formats: Vec<String>, enums: Vec<EnumNames>) -> Shown {
        Shown {
            symbols: Default::default(),
            time_formats,
            enums,
            wall_offset: i128::from(clock_ns(libc::CLOCK_REALTIME))
                - i128::from(clock_ns(libc::CLOCK_MONOTONIC)),
            users: OnceCell::new(),
            kernel: OnceCell::new(),
            cgroups: OnceCell::new(),
            cgroup_paths: RefCell::default(),
        }
    }

    /// Converts a `CLOCK_MONOTONIC` time to nanoseconds since the Unix epoch,
    /// and to local time with milliseconds.
    pub fn wall_time(&self, monotonic: u64) -> (u64, String) {
        let wall = i128::from(monotonic) + self.wall_offset;
        let text = match Moment::local(wall) {
            Some(moment) => format!(
                "{}.{:03}",
                timefmt::format("%T", &moment),
                moment.nanos / 1_000_000
            ),
            None => wall.to_string(),
        };
        (u64::try_from(wall).unwrap_or(0), text)
    }

    /// Converts `value` to text. The ID of a user with no name, or a time that
    /// libc can't convert, is shown as a number.
    pub fn show(&self, how: Formatted, value: u64) -> Value {
        let text = match how {
            Formatted::Syscall => crate::arch::syscall_name(value)
                .map(str::to_owned)
                .unwrap_or_else(|| (value as i64).to_string()),
            Formatted::User => {
                let uid = value as u32;
                match self.users.get_or_init(read_users).get(&uid) {
                    Some(name) => return Value::Str(name.clone()),
                    None => uid.to_string(),
                }
            }
            Formatted::Ipv4 => {
                // The value is in network byte order, so its first byte in
                // memory is the first part of the address.
                let [a, b, c, d] = (value as u32).to_le_bytes();
                format!("{a}.{b}.{c}.{d}")
            }
            Formatted::Time { format } => {
                let wall = i128::from(value) + self.wall_offset;
                let format = self.time_formats.get(format as usize);
                match (format, Moment::local(wall)) {
                    (Some(format), Some(moment)) => timefmt::format(format, &moment),
                    _ => value.to_string(),
                }
            }
            Formatted::KernelSymbol => self
                .kernel
                .get_or_init(|| KernelSymbols::read(Include::All))
                .name(value),
            Formatted::Error => crate::names::error(value)
                .map(str::to_owned)
                .unwrap_or_else(|| (value as i64).to_string()),
            Formatted::Signal => {
                crate::names::signal(value).unwrap_or_else(|| (value as i64).to_string())
            }
            Formatted::Cgroup => match self.cgroup_path(value) {
                Some(path) => return Value::Str(path),
                None => value.to_string(),
            },
            // A value that has no name in the enum, such as a combination of
            // flags, is shown as a number.
            Formatted::Enum { names } => {
                let names = self.enums.get(names as usize).map_or(&[][..], |n| &n[..]);
                match names.iter().find(|(v, _)| *v == value) {
                    Some((_, name)) => name.clone(),
                    None => (value as i64).to_string(),
                }
            }
        };
        Value::Str(text.into_bytes())
    }

    fn cgroup_path(&self, id: u64) -> Option<Vec<u8>> {
        let mut paths = self.cgroup_paths.borrow_mut();
        if let Some(path) = paths.get(&id) {
            return Some(path.clone());
        }
        let cgroups = self.cgroups.get_or_init(|| Cgroups::open().ok());
        let path = cgroups.as_ref()?.path(id)?;
        if paths.len() >= MAX_CGROUPS {
            paths.clear();
        }
        paths.insert(id, path.clone());
        Some(path)
    }
}

fn read_users() -> HashMap<u32, Vec<u8>> {
    let mut text = Vec::new();
    if let Ok(file) = std::fs::File::open("/etc/passwd") {
        let _ = file.take(MAX_PASSWD_BYTES).read_to_end(&mut text);
    }
    parse_passwd(&text)
}

// Parses lines of the form `name:password:uid:...`. If several lines have the
// same ID, the first name is used, as in getpwuid.
pub(crate) fn parse_passwd(text: &[u8]) -> HashMap<u32, Vec<u8>> {
    let mut users = HashMap::new();
    for line in text.split(|&b| b == b'\n') {
        let mut fields = line.split(|&b| b == b':');
        let (Some(name), Some(_), Some(uid)) = (fields.next(), fields.next(), fields.next()) else {
            continue;
        };
        let Some(uid) = std::str::from_utf8(uid).ok().and_then(|u| u.parse().ok()) else {
            continue;
        };
        if !name.is_empty() {
            users.entry(uid).or_insert_with(|| name.to_vec());
        }
    }
    users
}

fn clock_ns(clock: libc::clockid_t) -> u64 {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime writes the timespec we pass.
    unsafe { libc::clock_gettime(clock, &mut now) };
    now.tv_sec as u64 * 1_000_000_000 + now.tv_nsec as u64
}

/// Formats an address for `ntop()` of an array or `macaddr()`. It is IPv4 (4
/// bytes), IPv6 (16 bytes) or MAC (6 bytes), in network byte order as in the
/// kernel.
pub fn address(bytes: &[u8]) -> String {
    match *bytes {
        [a, b, c, d] => std::net::Ipv4Addr::new(a, b, c, d).to_string(),
        [a, b, c, d, e, f] => format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}"),
        _ => match <[u8; 16]>::try_from(bytes) {
            Ok(v6) => std::net::Ipv6Addr::from(v6).to_string(),
            Err(_) => crate::format::escape_raw(bytes),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_user_names() {
        let users = parse_passwd(
            b"root:x:0:0::/root:/bin/sh\nbad line\nweb:x:33:33\nalias:x:0:0\n:x:7:7\n",
        );
        assert_eq!(users.get(&0).map(Vec::as_slice), Some(&b"root"[..]));
        assert_eq!(users.get(&33).map(Vec::as_slice), Some(&b"web"[..]));
        assert_eq!(users.len(), 2);
    }

    #[test]
    fn shows_addresses_and_unknown_users() {
        let shown = Shown::default();
        // 10.1.2.3 as a `__be32` that was read on a little-endian machine.
        let address = u32::from_le_bytes([10, 1, 2, 3]);
        assert_eq!(
            shown.show(Formatted::Ipv4, address.into()),
            Value::Str(b"10.1.2.3".to_vec())
        );
        shown.users.set(HashMap::new()).unwrap();
        assert_eq!(
            shown.show(Formatted::User, 4242),
            Value::Str(b"4242".to_vec())
        );
    }

    #[test]
    fn shows_kernel_symbols() {
        let shown = Shown::default();
        let symbols = KernelSymbols::parse("ffffffff81001000 t do_one\n", Include::All);
        shown.kernel.set(symbols).unwrap();
        let show = |address| shown.show(Formatted::KernelSymbol, address);
        assert_eq!(show(0xffffffff81001000), Value::Str(b"do_one".to_vec()));
        assert_eq!(show(0), Value::Str(b"0x0".to_vec()));
    }

    #[test]
    fn shows_errors_and_signals() {
        let shown = Shown::default();
        let show = |how, value: i64| match shown.show(how, value as u64) {
            Value::Str(text) => String::from_utf8(text).unwrap(),
            other => panic!("{other:?}"),
        };
        assert_eq!(show(Formatted::Error, -13), "Permission denied");
        assert_eq!(show(Formatted::Error, -4000), "-4000");
        assert_eq!(show(Formatted::Signal, 9), "SIGKILL");
        assert_eq!(show(Formatted::Signal, 0), "0");
    }

    #[test]
    fn shows_cgroups_already_found_and_unknown_ones() {
        let shown = Shown::default();
        shown.cgroups.set(None).unwrap();
        shown
            .cgroup_paths
            .borrow_mut()
            .insert(42, b"/system.slice".to_vec());
        let show = |id| shown.show(Formatted::Cgroup, id);
        assert_eq!(show(42), Value::Str(b"/system.slice".to_vec()));
        assert_eq!(show(43), Value::Str(b"43".to_vec()));
    }

    #[test]
    fn shows_enum_values_by_name() {
        let shown = Shown::new(
            Vec::new(),
            vec![vec![(1, "ON".to_string()), (u64::MAX, "MINUS".to_string())]],
        );
        let show = |value| shown.show(Formatted::Enum { names: 0 }, value);
        assert_eq!(show(1), Value::Str(b"ON".to_vec()));
        assert_eq!(show(u64::MAX), Value::Str(b"MINUS".to_vec()));
        assert_eq!(
            show(3),
            Value::Str(b"3".to_vec()),
            "a value it doesn't name"
        );
        let other = shown.show(Formatted::Enum { names: 1 }, 1);
        assert_eq!(other, Value::Str(b"1".to_vec()), "names it doesn't have");
    }

    #[test]
    fn shows_addresses_from_bytes() {
        assert_eq!(address(&[10, 0, 0, 1]), "10.0.0.1");
        let mut v6 = [0; 16];
        v6[0] = 0x20;
        v6[1] = 0x01;
        v6[2] = 0x0d;
        v6[3] = 0xb8;
        v6[15] = 1;
        assert_eq!(address(&v6), "2001:db8::1");
        assert_eq!(address(&[0, 0x1b, 2, 0xff, 0, 9]), "00:1b:02:ff:00:09");
    }

    mod props {
        use proptest::prelude::*;

        use super::*;

        proptest! {
            // Each uid gets the first name listed with it. Lines that aren't
            // in the form `name:password:uid:...` are skipped.
            #[test]
            fn reads_passwd(lines in prop::collection::vec(
                prop_oneof![
                    ("[a-z]{0,6}", 0u32..8).prop_map(|(name, uid)| format!("{name}:x:{uid}:0::/:/bin/sh")),
                    "[^\n]{0,12}",
                ],
                0..12,
            )) {
                let users = parse_passwd(lines.join("\n").as_bytes());
                let mut expected: HashMap<u32, Vec<u8>> = HashMap::new();
                for line in &lines {
                    let fields: Vec<&str> = line.split(':').collect();
                    if let [name, _, uid, ..] = fields[..]
                        && !name.is_empty()
                        && let Ok(uid) = uid.parse::<u32>()
                    {
                        expected.entry(uid).or_insert_with(|| name.as_bytes().to_vec());
                    }
                }
                prop_assert_eq!(users, expected);
            }
        }
    }
}
