//! The plan hash that ties a `run --approved HASH` to an earlier `check`.
//!
//! The hash covers what a run would do: the script, the limits, whether
//! scry's own processes are traced, the probes the script expands to, and
//! the host it runs on. Any change to these gives a different hash, so a run
//! refuses to start if something changed by accident since the check.
//!
//! It doesn't prove that a person approved the plan: anyone, an AI agent
//! included, can copy a hash from a `check`. Real approval belongs in that
//! agent's own permission prompt.

use sha2::{Digest, Sha256};

use crate::protocol::{Import, Limits, TargetInfo};

/// How many hex digits of the SHA-256 hash are shown. 64 bits are plenty to
/// catch accidental changes, and short enough to read and paste.
const HASH_DIGITS: usize = 16;

/// What a plan hash covers.
pub struct PlanIdentity<'a> {
    pub script: &'a str,
    /// The imported files. The hash covers their contents but not their names.
    pub imports: &'a [Import],
    /// The script's arguments.
    pub params: &'a [String],
    /// The process given with `-p`.
    pub pid: Option<u32>,
    /// The command given with `-c`.
    pub command: Option<&'a str>,
    pub limits: &'a Limits,
    pub include_self: bool,
    /// Every probe the run attaches to, as `tracepoint:CATEGORY:NAME`.
    pub probes: &'a [String],
    pub target: &'a TargetInfo,
}

impl PlanIdentity<'_> {
    /// Returns the hash as lowercase hex.
    pub fn hash(&self) -> String {
        let mut hasher = Fields(Sha256::new());
        // Change the version whenever a field is added, removed or reordered,
        // so that an old hash never matches a plan with fields it didn't
        // cover.
        hasher.field(b"scry plan v4");
        hasher.field(self.script.as_bytes());
        hasher.field(&(self.imports.len() as u64).to_le_bytes());
        for import in self.imports {
            hasher.field(import.text.as_bytes());
        }
        hasher.field(&(self.params.len() as u64).to_le_bytes());
        for param in self.params {
            hasher.field(param.as_bytes());
        }
        hasher.field(&self.pid.map_or(0, |p| u64::from(p) + 1).to_le_bytes());
        match self.command {
            Some(command) => hasher.field(command.as_bytes()),
            None => hasher.field(b"no command"),
        }
        let Limits {
            duration,
            map_entries,
            max_map_memory,
            max_events,
            max_probes,
        } = self.limits;
        match duration {
            Some(duration) => hasher.field(&duration.as_nanos().to_le_bytes()),
            None => hasher.field(b"no time limit"),
        }
        hasher.field(&map_entries.to_le_bytes());
        hasher.field(&max_map_memory.to_le_bytes());
        hasher.field(&max_events.to_le_bytes());
        hasher.field(&max_probes.to_le_bytes());
        hasher.field(&[self.include_self as u8]);
        hasher.field(&(self.probes.len() as u64).to_le_bytes());
        for probe in self.probes {
            hasher.field(probe.as_bytes());
        }
        let TargetInfo {
            hostname,
            kernel,
            arch,
        } = self.target;
        hasher.field(hostname.as_bytes());
        hasher.field(kernel.as_bytes());
        hasher.field(arch.as_bytes());
        let digest = hasher.0.finalize();
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        hex[..HASH_DIGITS].to_string()
    }
}

/// Whether `approved`, as typed by the user, is the plan hash `hash`. Case and
/// surrounding spaces are ignored.
pub fn matches(approved: &str, hash: &str) -> bool {
    approved.trim().eq_ignore_ascii_case(hash)
}

// Hashes each field with its length in front, so that two different lists of
// fields never hash the same bytes.
struct Fields(Sha256);

impl Fields {
    fn field(&mut self, bytes: &[u8]) {
        self.0.update((bytes.len() as u64).to_le_bytes());
        self.0.update(bytes);
    }
}

/// The identity of the machine this process runs on, from `uname(2)`.
pub fn this_target() -> TargetInfo {
    // SAFETY: `uname` fills the struct it is given, and zeroes are a valid
    // starting value for it.
    let mut name: libc::utsname = unsafe { std::mem::zeroed() };
    if unsafe { libc::uname(&mut name) } != 0 {
        return TargetInfo {
            hostname: String::new(),
            kernel: String::new(),
            arch: String::new(),
        };
    }
    let text = |field: &[libc::c_char]| {
        let bytes: Vec<u8> = field
            .iter()
            .take_while(|&&c| c != 0)
            .map(|&c| c as u8)
            .collect();
        String::from_utf8_lossy(&bytes).into_owned()
    };
    TargetInfo {
        hostname: text(&name.nodename),
        kernel: text(&name.release),
        arch: text(&name.machine),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn limits() -> Limits {
        Limits {
            duration: Some(Duration::from_secs(10)),
            map_entries: 4096,
            max_map_memory: 64 << 20,
            max_events: 10_000,
            max_probes: 100,
        }
    }

    fn target() -> TargetInfo {
        TargetInfo {
            hostname: "web1".to_string(),
            kernel: "6.12.0".to_string(),
            arch: "x86_64".to_string(),
        }
    }

    fn hash(
        change: impl FnOnce(&mut String, &mut Limits, &mut Vec<String>, &mut TargetInfo),
    ) -> String {
        let mut script = "tracepoint:sched:sched_switch { @ = count(); }".to_string();
        let mut limits = limits();
        let mut probes = vec!["tracepoint:sched:sched_switch".to_string()];
        let mut target = target();
        change(&mut script, &mut limits, &mut probes, &mut target);
        PlanIdentity {
            params: &[],
            pid: None,
            command: None,
            script: &script,
            imports: &[],
            limits: &limits,
            include_self: false,
            probes: &probes,
            target: &target,
        }
        .hash()
    }

    #[test]
    fn changes_with_anything_the_plan_covers() {
        let base = hash(|_, _, _, _| {});
        assert_eq!(base.len(), HASH_DIGITS);
        assert!(base.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(base, hash(|_, _, _, _| {}), "the same plan hashes the same");
        let changed = [
            hash(|s, _, _, _| s.push(' ')),
            hash(|_, l, _, _| l.duration = None),
            hash(|_, l, _, _| l.duration = Some(Duration::from_secs(11))),
            hash(|_, l, _, _| l.map_entries += 1),
            hash(|_, l, _, _| l.max_map_memory += 1),
            hash(|_, l, _, _| l.max_events += 1),
            hash(|_, l, _, _| l.max_probes += 1),
            hash(|_, _, p, _| p.push("tracepoint:sched:sched_wakeup".to_string())),
            hash(|_, _, _, t| t.hostname = "web2".to_string()),
            hash(|_, _, _, t| t.kernel = "6.12.1".to_string()),
            hash(|_, _, _, t| t.arch = "aarch64".to_string()),
        ];
        for (index, other) in changed.iter().enumerate() {
            assert_ne!(&base, other, "change {index} kept the hash");
        }
        let include_self = PlanIdentity {
            params: &[],
            pid: None,
            command: None,
            script: "tracepoint:sched:sched_switch { @ = count(); }",
            imports: &[],
            limits: &limits(),
            include_self: true,
            probes: &["tracepoint:sched:sched_switch".to_string()],
            target: &target(),
        }
        .hash();
        assert_ne!(base, include_self);
    }

    #[test]
    fn covers_what_imported_files_say() {
        let with = |imports: &[(&str, &str)]| {
            let imports: Vec<Import> = imports
                .iter()
                .map(|(name, text)| Import {
                    name: name.to_string(),
                    text: text.to_string(),
                })
                .collect();
            PlanIdentity {
                script: "import \"a.scry\";",
                imports: &imports,
                params: &[],
                pid: None,
                command: None,
                limits: &limits(),
                include_self: false,
                probes: &[],
                target: &target(),
            }
            .hash()
        };
        let base = with(&[("a.scry", "k:x { }")]);
        assert_ne!(base, with(&[("a.scry", "k:y { }")]));
        assert_ne!(base, with(&[("a.scry", "k:x { }"), ("b.scry", "")]));
        // The same files imported from another directory make the same plan.
        assert_eq!(base, with(&[("../lib/a.scry", "k:x { }")]));
    }

    #[test]
    fn keeps_fields_apart() {
        // Moving bytes from one field to the next changes the hash.
        let a = hash(|_, _, _, t| {
            t.hostname = "web".to_string();
            t.kernel = "16.12.0".to_string();
        });
        let b = hash(|_, _, _, t| {
            t.hostname = "web1".to_string();
            t.kernel = "6.12.0".to_string();
        });
        assert_ne!(a, b);
    }

    #[test]
    fn matches_what_the_user_typed() {
        assert!(matches("0123456789abcdef", "0123456789abcdef"));
        assert!(matches(" 0123456789ABCDEF\n", "0123456789abcdef"));
        assert!(!matches("0123456789abcde", "0123456789abcdef"));
        assert!(!matches("", "0123456789abcdef"));
    }

    #[test]
    fn names_this_machine() {
        let target = this_target();
        assert!(!target.kernel.is_empty());
        assert_eq!(target.arch, std::env::consts::ARCH);
    }
}
