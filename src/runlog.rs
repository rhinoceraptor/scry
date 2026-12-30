//! The local log of runs. It records when each run was started, by whom, on
//! which host, with what script and limits, and how it ended.
//!
//! SSH tunnels may not keep such a record, so the machine where a run is
//! started does. Scripts can be sensitive, so only the owner can read the log,
//! and it never contains trace output.
//!
//! Each run adds two JSON lines with the same `id`: one when it starts and one
//! when it ends. A run that was killed only has the first.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value as Json, json};

use crate::output::{json_limits, json_stop_reason};
use crate::protocol::{Import, Limits, StopReason};

/// The version of the JSON format, which is included in every line.
const SCHEMA: u32 = 1;

/// Returns the path of the log: `$XDG_STATE_HOME/scry/runs.jsonl`, or the same
/// under `~/.local/state` if that isn't set. Returns `None` if `HOME` isn't
/// set either.
pub fn default_path() -> Option<PathBuf> {
    let state = match std::env::var_os("XDG_STATE_HOME") {
        Some(dir) if Path::new(&dir).is_absolute() => PathBuf::from(dir),
        _ => {
            let home = std::env::var_os("HOME").filter(|h| Path::new(h).is_absolute())?;
            Path::new(&home).join(".local/state")
        }
    };
    Some(state.join("scry/runs.jsonl"))
}

/// What a run was asked to do.
pub struct RunStart<'a> {
    /// The host as given with `--host`, or `local`.
    pub host: &'a str,
    /// The script's name: `-e`, `stdin` or a path.
    pub source_name: &'a str,
    pub script: &'a str,
    pub imports: &'a [Import],
    pub params: &'a [String],
    pub pid: Option<u32>,
    pub command: Option<&'a str>,
    pub limits: &'a Limits,
    pub include_self: bool,
    pub approved: Option<&'a str>,
}

/// How a run ended.
pub enum Outcome {
    /// The run finished, and stopped for this reason.
    Finished(StopReason),
    /// The run was refused or failed, with a stable code.
    Failed { code: String, message: String },
    /// Something failed outside the run itself, such as the connection.
    Error(String),
}

/// The log entry of a run that has started.
pub struct RunLog {
    file: File,
    id: String,
    started: Instant,
}

impl RunLog {
    /// Opens the log at `path` and records the start of a run. If the log or
    /// its directory don't exist, they are created with access for this user
    /// only.
    pub fn start(path: &Path, run: &RunStart) -> io::Result<RunLog> {
        let file = open(path)?;
        let now = SystemTime::now();
        let since_epoch = now.duration_since(UNIX_EPOCH).unwrap_or_default();
        let id = format!("{}-{}", since_epoch.as_nanos(), std::process::id());
        let mut log = RunLog {
            file,
            id,
            started: Instant::now(),
        };
        let uid = unsafe { libc::getuid() };
        let env = |name| std::env::var(name).ok();
        log.write(json!({
            "event": "start",
            "time": timestamp(now),
            "user": {
                "uid": uid,
                "name": env("USER").or_else(|| env("LOGNAME")),
                "sudo_user": env("SUDO_USER"),
            },
            "host": run.host,
            "source": run.source_name,
            "script": run.script,
            "imports": run.imports.iter().map(|i| json!({
                "source": i.name,
                "script": i.text,
            })).collect::<Vec<_>>(),
            "params": run.params,
            "pid": run.pid,
            "command": run.command,
            "limits": json_limits(run.limits),
            "include_self": run.include_self,
            "approved": run.approved,
        }))?;
        Ok(log)
    }

    /// Records how the run ended.
    pub fn finish(mut self, outcome: &Outcome) -> io::Result<()> {
        let mut record = json!({
            "event": "end",
            "time": timestamp(SystemTime::now()),
            "elapsed_ms": self.started.elapsed().as_millis() as u64,
        });
        let fields = match outcome {
            Outcome::Finished(reason) => {
                let (reason, signal) = json_stop_reason(reason);
                json!({ "outcome": "finished", "reason": reason, "signal": signal })
            }
            Outcome::Failed { code, message } => {
                json!({ "outcome": "failed", "code": code, "message": message })
            }
            Outcome::Error(message) => json!({ "outcome": "error", "message": message }),
        };
        if let (Json::Object(record), Json::Object(fields)) = (&mut record, fields) {
            record.extend(fields);
        }
        self.write(record)
    }

    // Writes one line, starting with the schema and the id of the run.
    fn write(&mut self, record: Json) -> io::Result<()> {
        let mut line = json!({ "schema": SCHEMA, "id": self.id });
        if let (Json::Object(line), Json::Object(record)) = (&mut line, record) {
            line.extend(record);
        }
        let mut text = line.to_string();
        text.push('\n');
        // Use a single write, so that lines from simultaneous runs don't get
        // mixed up.
        self.file.write_all(text.as_bytes())
    }
}

// Opens the log for appending. Only the owner can enter the directory and read
// the file. If the log belongs to someone else or is a symlink, it is refused.
fn open(path: &Path) -> io::Result<File> {
    if let Some(dir) = path.parent() {
        DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    }
    let file = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::other(format!("{} isn't a file", path.display())));
    }
    if meta.uid() != unsafe { libc::geteuid() } {
        return Err(io::Error::other(format!(
            "{} belongs to another user",
            path.display()
        )));
    }
    // An older log may have been created with looser permissions.
    if meta.mode() & 0o077 != 0 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

// Formats a time in UTC as RFC 3339 with milliseconds:
// 2026-12-24T09:30:00.123Z.
fn timestamp(time: SystemTime) -> String {
    let since = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = since.as_secs();
    let (year, month, day) = civil_date(secs / 86_400);
    let of_day = secs % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        of_day / 3600,
        of_day / 60 % 60,
        of_day % 60,
        since.subsec_millis()
    )
}

// Returns the proleptic Gregorian date `days` after 1970-01-01. The calendar
// repeats every 400 years (146,097 days). Counting these eras from 0000-03-01
// puts the leap day at the end of each year.
fn civil_date(days: u64) -> (u64, u64, u64) {
    let days = days + 719_468; // 0000-03-01 to 1970-01-01
    let era = days / 146_097;
    let day_of_era = days % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_from_march = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_from_march + 2) / 5 + 1;
    let month = if month_from_march < 10 {
        month_from_march + 3
    } else {
        month_from_march - 9
    };
    let year = era * 400 + year_of_era + u64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn formats_times_in_utc() {
        let at = |secs: u64, millis: u64| {
            timestamp(UNIX_EPOCH + Duration::from_secs(secs) + Duration::from_millis(millis))
        };
        assert_eq!(at(0, 0), "1970-01-01T00:00:00.000Z");
        assert_eq!(at(951_782_400, 5), "2000-02-29T00:00:00.005Z");
        assert_eq!(at(951_868_800, 0), "2000-03-01T00:00:00.000Z");
        assert_eq!(at(1_798_158_645, 123), "2026-12-25T00:30:45.123Z");
        assert_eq!(at(4_107_542_399, 999), "2100-02-28T23:59:59.999Z");
        assert_eq!(at(4_107_542_400, 0), "2100-03-01T00:00:00.000Z");
    }

    fn scratch_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("scry-runlog-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn start() -> RunStart<'static> {
        static LIMITS: Limits = Limits {
            duration: Some(Duration::from_secs(5)),
            map_entries: 4096,
            max_map_memory: 64 << 20,
            max_events: 10_000,
            max_probes: 100,
        };
        RunStart {
            host: "web1",
            source_name: "-e",
            script: "BEGIN { exit(); }",
            imports: &[],
            limits: &LIMITS,
            params: &[],
            pid: None,
            command: None,
            include_self: false,
            approved: Some("0123456789abcdef"),
        }
    }

    #[test]
    fn logs_the_start_and_end_of_each_run() {
        let dir = scratch_dir("log");
        let path = dir.join("state/scry/runs.jsonl");
        let log = RunLog::start(&path, &start()).unwrap();
        log.finish(&Outcome::Finished(StopReason::Signal {
            name: "SIGINT".to_string(),
        }))
        .unwrap();
        let log = RunLog::start(&path, &start()).unwrap();
        log.finish(&Outcome::Failed {
            code: "plan-changed".to_string(),
            message: "no".to_string(),
        })
        .unwrap();

        let text = fs::read_to_string(&path).unwrap();
        let lines: Vec<Json> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 4);
        let first = &lines[0];
        assert_eq!(first["schema"], 1);
        assert_eq!(first["event"], "start");
        assert_eq!(first["host"], "web1");
        assert_eq!(first["script"], "BEGIN { exit(); }");
        assert_eq!(first["limits"]["duration_ms"], 5000);
        assert_eq!(first["approved"], "0123456789abcdef");
        assert_eq!(first["user"]["uid"], unsafe { libc::getuid() });
        assert_eq!(lines[1]["id"], first["id"]);
        assert_eq!(lines[1]["event"], "end");
        assert_eq!(lines[1]["outcome"], "finished");
        assert_eq!(lines[1]["reason"], "signal");
        assert_eq!(lines[1]["signal"], "SIGINT");
        assert_eq!(lines[3]["outcome"], "failed");
        assert_eq!(lines[3]["code"], "plan-changed");
        assert_ne!(lines[2]["id"], first["id"]);

        // Only the owner can read the log or list its directory.
        let mode = |p: &Path| fs::metadata(p).unwrap().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(path.parent().unwrap()), 0o700);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn tightens_a_loose_log_and_refuses_links() {
        let dir = scratch_dir("perms");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("runs.jsonl");
        fs::write(&path, "").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        RunLog::start(&path, &start()).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);

        let link = dir.join("link.jsonl");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(RunLog::start(&link, &start()).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    mod props {
        use proptest::prelude::*;

        use super::super::civil_date;

        fn days_in_month(year: u64, month: u64) -> u64 {
            let leap =
                year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
            match month {
                2 if leap => 29,
                2 => 28,
                4 | 6 | 9 | 11 => 30,
                _ => 31,
            }
        }

        // Counts the days since 1970-01-01 in a different way: whole years,
        // then whole months, then days.
        fn days_since_epoch(year: u64, month: u64, day: u64) -> u64 {
            let leap_years_before = |y: u64| (y - 1) / 4 - (y - 1) / 100 + (y - 1) / 400;
            let years = 365 * (year - 1970) + leap_years_before(year) - leap_years_before(1970);
            let months: u64 = (1..month).map(|m| days_in_month(year, m)).sum();
            years + months + day - 1
        }

        proptest! {
            #[test]
            fn counts_days_from_the_epoch(days in 0u64..10_000_000) {
                let (year, month, day) = civil_date(days);
                prop_assert_eq!(days_since_epoch(year, month, day), days);
            }

            // Every date is valid, and consecutive days have consecutive
            // dates.
            #[test]
            fn days_follow_each_other(days in 0u64..10_000_000) {
                let (year, month, day) = civil_date(days);
                prop_assert!((1..=12).contains(&month));
                prop_assert!((1..=days_in_month(year, month)).contains(&day));
                let expected = if day < days_in_month(year, month) {
                    (year, month, day + 1)
                } else if month < 12 {
                    (year, month + 1, 1)
                } else {
                    (year + 1, 1, 1)
                };
                prop_assert_eq!(civil_date(days + 1), expected);
            }
        }
    }
}
