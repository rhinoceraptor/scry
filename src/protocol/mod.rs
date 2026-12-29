//! Messages from `runtime` to `output`, and the request and replies between
//! the local side and an agent.
//!
//! The runtime never prints. It reports what happened as [`Message`]s, and
//! `output` turns them into text or JSON. Locally they are passed by function
//! call. In remote mode an agent on the traced host runs the request, and
//! the same messages travel back over SSH as [`wire`] frames, which is why
//! they are plain data that serde can encode, and why they carry a version.

pub mod wire;

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::syntax::diagnostic::{Diagnostic, Severity};

/// The protocol version, which is scry's own: both sides must be the same
/// release.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Message {
    /// Something found before the run that makes its results incomplete,
    /// such as a kernel that loses events. `code` is stable, like a
    /// diagnostic's.
    Warning { code: String, message: String },
    /// Every probe is attached and counting has begun.
    Started {
        version: String,
        /// Each probe, written as in a script: `tracepoint:CATEGORY:NAME`.
        probes: Vec<String>,
        maps: Vec<MapMeta>,
        /// The script's `printf` formats. [`Message::Printf`] indexes into
        /// this.
        formats: Vec<String>,
        limits: Limits,
        /// The kernel memory the maps were estimated to take, in bytes.
        estimated_map_memory: u64,
        /// Processes the probes leave out: this tool and the processes that
        /// started it, so it doesn't trace its own work.
        excluded: Vec<Process>,
        /// The one process kernel probes trace, from `-p`.
        only: Option<u32>,
    },
    /// A `printf` ran in the kernel. `format` indexes the formats in
    /// [`Message::Started`], and there is one value per conversion.
    Printf { format: u32, args: Vec<Value> },
    /// An `errorf()` or `warnf()` ran: like [`Message::Printf`], for the
    /// user to see apart from the results. The run goes on.
    Report {
        report: Report,
        format: u32,
        args: Vec<Value>,
    },
    /// The probes are being detached, which takes the kernel a moment for
    /// each. Only sent when there are enough of them for the wait to show.
    Detaching { probes: u32 },
    /// A map's contents once the probes have stopped.
    Map(MapSnapshot),
    /// The run is over.
    /// What a pair couldn't match, sent at the end with the maps.
    Pair(PairStats),
    Finished {
        reason: StopReason,
        elapsed: Duration,
        /// Events (`printf` or `exit()`) that were lost because the ring
        /// buffer was full.
        lost_events: u64,
        /// `printf` events an agent dropped because the connection to the
        /// local side couldn't keep up.
        dropped_events: u64,
        /// Loops stopped after their most passes, short of their end.
        cut_loops: u64,
    },
}

/// Where an `errorf()` or `warnf()` is in the script, and which it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub severity: Severity,
    pub file: String,
    pub line: u32,
}

/// What a pair counted that didn't become a duration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairStats {
    pub name: String,
    /// Whether this is the report at the end of the run, rather than one
    /// sent with `print(open(NAME))`.
    pub stopped: bool,
    /// Starts with no end yet.
    pub open: u64,
    /// Starts for a key that was already open, which replaced it.
    pub restarted: u64,
    /// Ends with no open start for their key.
    pub unmatched: u64,
    /// Starts that couldn't be kept because the map was full.
    pub dropped: u64,
    /// Starts of a nested pair that already had the most open for their
    /// key.
    pub too_deep: u64,
}

/// A process, by ID and name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Process {
    pub pid: u32,
    /// The kernel's name for it (`comm`): raw bytes, untrusted.
    pub name: Vec<u8>,
}

/// A map's name and the types of its key parts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapMeta {
    /// As written in the script: `@` or `@name`.
    pub name: String,
    /// One per key part, such as `int` or `string[16]`.
    pub key_types: Vec<String>,
    /// What the values hold, as written in a script: `count()`, `sum(int)`,
    /// `min(uint)` and so on.
    pub value: String,
    /// The kind of map in the kernel: as a script declares it, such as
    /// `lruhash`, or `array` or `percpuarray` for one with no key.
    pub kind: String,
    /// The most entries it holds. A histogram takes one for each of a key's
    /// buckets.
    pub max_entries: u32,
    /// Whether the script declared the kind and size.
    pub declared: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapSnapshot {
    pub name: String,
    pub entries: Vec<MapEntry>,
    /// Events that couldn't be counted because an insert failed, usually
    /// because the map was full.
    pub failed_updates: u64,
    /// Whether the kernel evicted entries to make room for others, which
    /// maps declared `lruhash` or `percpulruhash` do. Entries read while
    /// probes run can miss a few evictions.
    pub evicted: bool,
    /// What `normalize()` divided the values by, if it did.
    pub divided_by: Option<u64>,
}

/// One key and its value, merged across CPUs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapEntry {
    /// One value per key part. Empty for a map with no key.
    pub key: Vec<Value>,
    pub value: Aggregate,
}

/// A map value. Every entry of a map has the same kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Aggregate {
    Count(u64),
    Sum(Value),
    Min(Value),
    Max(Value),
    /// The mean, rounded toward zero, and how many values it is over.
    Avg {
        average: Value,
        count: u64,
    },
    /// How many values there were, their mean rounded toward zero, and
    /// their total.
    Stats {
        count: u64,
        average: Value,
        total: Value,
    },
    /// The buckets that have counts, in order.
    Hist(Vec<Bucket>),
    /// A linear histogram's buckets that have counts, in order. See
    /// [`Linear::range`] for what each holds.
    Lhist {
        linear: Linear,
        buckets: Vec<Bucket>,
    },
    /// A log-linear histogram's buckets that have counts, in order. See
    /// [`LogLinear::range`] for what each holds.
    Llhist {
        log: LogLinear,
        buckets: Vec<Bucket>,
    },
    /// The intervals of a time series that have values, in order.
    Tseries {
        /// How long each is, in nanoseconds.
        interval: u64,
        points: Vec<Point>,
    },
    /// The value last assigned.
    Value(Value),
    /// How long ago something started, in nanoseconds: an open pair.
    Age(u64),
}

/// One histogram bucket: how many values fell in it. Bucket 0 holds
/// negative values, 1 holds zero, and `k` above that holds values from
/// `2^(k-2)` up to `2^(k-1) - 1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bucket {
    pub index: u32,
    pub count: u64,
}

impl Bucket {
    /// The smallest and largest value in the bucket, as signed numbers so
    /// that bucket 0 can start at `i64::MIN`.
    pub fn range(&self) -> (i128, i128) {
        match self.index {
            0 => (i64::MIN.into(), -1),
            1 => (0, 0),
            k => (1i128 << (k - 2), (1i128 << (k - 1)) - 1),
        }
    }
}

/// The value of one interval of a `tseries()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Point {
    /// When the interval starts, in nanoseconds since the Unix epoch.
    pub start: u64,
    /// The same, as the traced host's local time.
    pub time: String,
    pub value: Value,
}

/// A linear histogram's bounds: buckets `step` wide from `min` up to `max`,
/// between one for the values below `min` and one for `max` and above.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Linear {
    pub min: i64,
    pub max: i64,
    pub step: i64,
}

impl Linear {
    /// The smallest and largest value in a bucket, or `None` on the side
    /// with no bound: bucket 0 has no smallest, and the one after the
    /// last step has no largest.
    pub fn range(&self, index: u32) -> (Option<i128>, Option<i128>) {
        let (min, max, step) = (
            i128::from(self.min),
            i128::from(self.max),
            i128::from(self.step),
        );
        if index == 0 {
            return (None, Some(min - 1));
        }
        let low = min + step * i128::from(index - 1);
        if low >= max {
            return (Some(max), None);
        }
        (Some(low), Some((low + step).min(max) - 1))
    }
}

/// The shape of a log-linear histogram, from
/// `llhist(x, factor, low, high, steps)`. Each power of `factor` from
/// `factor^low` up to `factor^(high + 1)` is split into buckets
/// `factor^(m + 1) / steps` wide, so their bounds are round numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogLinear {
    pub factor: u64,
    pub low: u32,
    pub high: u32,
    pub steps: u64,
}

impl LogLinear {
    /// The most bounds [`LogLinear::bounds`] gives, whatever the agent
    /// sent.
    const MAX_BOUNDS: usize = 10_000;

    /// Where each bucket after the first starts, smallest first: bucket 0
    /// holds values below `factor^low`, bucket `i` those from `bounds[i - 1]`
    /// up to the next bound, and the last one those from `factor^(high + 1)`
    /// up. The checker refuses shapes whose bounds don't fit an `i64` or
    /// whose widths aren't whole; for those this stops early.
    pub fn bounds(&self) -> Vec<u64> {
        let mut bounds = Vec::new();
        if self.factor < 2 || self.steps == 0 || self.low > self.high {
            return bounds;
        }
        for m in self.low..=self.high {
            let (Some(start), Some(end)) =
                (self.factor.checked_pow(m), self.factor.checked_pow(m + 1))
            else {
                return bounds;
            };
            let width = end / self.steps;
            if width == 0 {
                return bounds;
            }
            // The magnitude's own start, then every multiple of the width
            // above it, up to the next magnitude.
            // Near the top of a u64 the next multiple can overflow, which
            // ends the magnitude like reaching `end` does.
            bounds.push(start);
            let mut next = (start / width + 1).checked_mul(width);
            while let Some(at) = next.filter(|&at| at < end) {
                if bounds.len() >= Self::MAX_BOUNDS {
                    return bounds;
                }
                bounds.push(at);
                next = at.checked_add(width);
            }
        }
        if let Some(last) = self.factor.checked_pow(self.high + 1) {
            bounds.push(last);
        }
        bounds
    }

    /// The smallest and largest value in a bucket, or `None` on the side
    /// with no bound: bucket 0 has no smallest, and the last has no
    /// largest.
    pub fn range(&self, index: u32) -> (Option<i128>, Option<i128>) {
        let bounds = self.bounds();
        let index = index as usize;
        let low = index
            .checked_sub(1)
            .and_then(|i| bounds.get(i))
            .map(|&b| i128::from(b));
        let high = bounds.get(index).map(|&b| i128::from(b) - 1);
        (low, high)
    }
}

impl Aggregate {
    /// The number to sort entries by.
    /// The value with its numbers divided by `by`, rounding toward zero,
    /// for `normalize()`. The number of values an `avg()` or `stats()` is
    /// over stays as it is, and so do histograms, which can't be
    /// normalized.
    pub fn divided_by(self, by: u64) -> Aggregate {
        let divide = |value: Value| match value {
            Value::Int(n) => Value::Int(n / by as i64),
            Value::Uint(n) => Value::Uint(n / by),
            other => other,
        };
        match self {
            Aggregate::Count(n) => Aggregate::Count(n / by),
            Aggregate::Sum(v) => Aggregate::Sum(divide(v)),
            Aggregate::Min(v) => Aggregate::Min(divide(v)),
            Aggregate::Max(v) => Aggregate::Max(divide(v)),
            Aggregate::Value(v) => Aggregate::Value(divide(v)),
            Aggregate::Avg { average, count } => Aggregate::Avg {
                average: divide(average),
                count,
            },
            Aggregate::Stats {
                count,
                average,
                total,
            } => Aggregate::Stats {
                count,
                average: divide(average),
                total: divide(total),
            },
            Aggregate::Tseries { interval, points } => Aggregate::Tseries {
                interval,
                points: points
                    .into_iter()
                    .map(|point| Point {
                        value: divide(point.value),
                        ..point
                    })
                    .collect(),
            },
            other @ (Aggregate::Hist(_)
            | Aggregate::Lhist { .. }
            | Aggregate::Llhist { .. }
            | Aggregate::Age(_)) => other,
        }
    }

    /// The one number the entry shows, if it shows one: not for
    /// `stats()`, histograms or ages.
    pub fn number(self) -> Option<Value> {
        match self {
            Aggregate::Count(n) => Some(Value::Uint(n)),
            Aggregate::Sum(v)
            | Aggregate::Min(v)
            | Aggregate::Max(v)
            | Aggregate::Value(v)
            | Aggregate::Avg { average: v, .. } => Some(v),
            _ => None,
        }
    }

    pub fn magnitude(&self) -> i128 {
        let value = match self {
            Aggregate::Count(n) | Aggregate::Age(n) => return i128::from(*n),
            Aggregate::Hist(buckets)
            | Aggregate::Lhist { buckets, .. }
            | Aggregate::Llhist { buckets, .. } => {
                return buckets.iter().map(|b| i128::from(b.count)).sum();
            }
            Aggregate::Sum(v) | Aggregate::Min(v) | Aggregate::Max(v) | Aggregate::Value(v) => v,
            Aggregate::Avg { average, .. } => average,
            Aggregate::Stats { total, .. } => total,
            Aggregate::Tseries { points, .. } => match points.last() {
                Some(point) => &point.value,
                None => return 0,
            },
        };
        match value {
            Value::Int(n) => i128::from(*n),
            Value::Uint(n) => i128::from(*n),
            Value::Str(_) | Value::Stack { .. } | Value::Bytes(_) | Value::Tuple(_) => 0,
        }
    }
}

/// A value read from the kernel. Strings are raw bytes: they come from
/// traced processes, so they may be invalid UTF-8 or contain anything at
/// all. `output` decides how to show them safely.
///
/// Values order integers numerically and strings bytewise, for stable output.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Value {
    Int(i64),
    Uint(u64),
    /// The bytes before the first NUL.
    Str(Vec<u8>),
    /// A stack trace, innermost frame first, each named as well as the
    /// traced host could, such as `vfs_read+0x12`. `lost` says why there
    /// are no frames, if the kernel couldn't record the stack. Frame names
    /// come from traced programs' files, so they are untrusted like strings.
    Stack {
        frames: Vec<String>,
        lost: Option<String>,
    },
    /// Bytes kept whole, NULs included, from `buf()`.
    Bytes(Vec<u8>),
    /// A tuple's elements, integers and strings.
    Tuple(Vec<Value>),
}

/// The limits a run was held to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    /// The run stops after this long. `None` runs until a signal, `exit()`
    /// or another limit.
    pub duration: Option<Duration>,
    /// How many entries each keyed map can hold.
    pub map_entries: u32,
    /// The run is refused if the maps are estimated to need more kernel
    /// memory than this, in bytes.
    pub max_map_memory: u64,
    /// The run stops after printing this many `printf` events.
    pub max_events: u64,
    /// The script is refused if it attaches to more probes than this, as a
    /// wildcard easily can.
    pub max_probes: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    /// The time limit ran out.
    TimeLimit,
    /// There were no probes or intervals to wait for, and no time limit.
    NothingToTrace,
    /// A signal asked us to stop, such as SIGINT from Ctrl-C.
    Signal { name: String },
    /// The script called `exit()`.
    Exit,
    /// The script printed `Limits::max_events` events.
    EventLimit,
    /// An agent lost its connection to the local side: its input closed,
    /// or nothing came for [`LINK_TIMEOUT`].
    Disconnected,
    /// The command `-c` started exited, with this code or killed by this
    /// signal.
    CommandExited {
        code: Option<i32>,
        signal: Option<String>,
    },
}

/// The first frame an agent sends, before it reads anything, so the local
/// side can stop early if the two binaries aren't the same version.
/// It must never change shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    pub version: String,
}

impl Hello {
    /// The hello this binary sends.
    pub fn ours() -> Hello {
        Hello {
            version: VERSION.to_string(),
        }
    }
}

/// What to do with a script, sent once to an agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub action: Action,
    /// The name to show for the script in errors: `-e`, `stdin` or a path.
    pub source_name: String,
    pub script: String,
    /// The files it imports, in the order the parser comes to them.
    pub imports: Vec<Import>,
    /// The script's arguments, `$1` and on.
    pub params: Vec<String>,
    /// Trace only this process, from `-p`.
    pub pid: Option<u32>,
    /// Start this command with `sh -c`, trace only it, and stop when it
    /// exits, from `-c`. Local runs only: agents refuse it.
    pub command: Option<String>,
    pub limits: Limits,
    /// Trace this tool's own processes too, which are left out by default.
    pub include_self: bool,
    /// Record user stacks' frames by build ID and file offset, from
    /// `--build-ids`, so they can be named after their process exits.
    pub build_ids: bool,
    /// For a run: the plan hash from an earlier `check`. The run is refused
    /// unless its own plan hashes the same.
    pub approved: Option<String>,
}

/// A file that a script imports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Import {
    /// Its path, as shown in errors. Only the local side reads the file.
    pub name: String,
    pub text: String,
}

/// What to do. Only [`Action::Run`] and [`Action::Check`] use the script.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action {
    /// Compile, load, attach and report.
    Run,
    /// Compile only, and report what a run would do.
    Check,
    /// List the probes matching `pattern`, with their arguments if `args`.
    Probes { pattern: Option<String>, args: bool },
    /// Check whether the host can be traced.
    Doctor,
}

/// What the local side can send an agent after the [`Request`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Control {
    /// Stop the run as a local Ctrl-C would, and send the results.
    Stop,
    /// Sent every [`PING_INTERVAL`], so the agent knows the local side is
    /// still there. A connection can go quiet without closing, such as
    /// when a laptop sleeps; the agent stops after [`LINK_TIMEOUT`] without
    /// hearing anything.
    Ping,
}

/// How often the local side sends [`Control::Ping`].
pub const PING_INTERVAL: Duration = Duration::from_secs(5);

/// How long an agent waits to hear from the local side before it stops
/// the run as if its input had closed.
pub const LINK_TIMEOUT: Duration = Duration::from_secs(30);

/// What came of a [`Request`], in order. A request ends with
/// [`Reply::Done`] or [`Reply::Failed`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reply {
    /// A warning or error about the script, to show against its text.
    Diagnostic(Diagnostic),
    /// What a run would do, for [`Action::Check`].
    Plan(Plan),
    /// The probes found, for [`Action::Probes`].
    Probes(Vec<ProbeInfo>),
    /// What `doctor` found, for [`Action::Doctor`].
    Doctor(Vec<DoctorCheck>),
    /// A message from the run, for [`Action::Run`].
    Message(Message),
    /// The request failed. `diagnosed` is true when a [`Reply::Diagnostic`]
    /// just before this already said everything, as for a script error.
    Failed {
        code: String,
        message: String,
        diagnosed: bool,
    },
    Done,
}

/// One thing `doctor` checked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorCheck {
    /// A short stable name, such as `kernel` or `privileges`.
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CheckStatus {
    Ok,
    /// Tracing works, but something may not.
    Warning,
    /// Tracing won't work until this is fixed.
    Problem,
}

impl CheckStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            CheckStatus::Ok => "ok",
            CheckStatus::Warning => "warning",
            CheckStatus::Problem => "problem",
        }
    }
}

/// A probe, as a script names it, such as `tracepoint:sched:sched_switch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeInfo {
    pub name: String,
    /// Its arguments, when they were asked for.
    pub args: Option<Vec<ProbeArg>>,
    /// Its return value as `retval`, when the arguments were asked for and
    /// the probe has one.
    pub retval: Option<ProbeArg>,
}

/// One argument of a probe, reached in a script as `args.NAME`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeArg {
    pub name: String,
    /// The C type the kernel declares.
    pub c_type: String,
    /// The type a script sees, such as `int` or `string[16]`, or why it
    /// can't be read yet.
    pub ty: String,
}

/// What `check` reports: what a run would attach and allocate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    /// The script's arguments.
    pub params: Vec<String>,
    /// The one process kernel probes trace, from `-p`.
    pub pid: Option<u32>,
    pub probes: Vec<String>,
    /// The period of each `interval` block.
    pub intervals: Vec<Duration>,
    pub maps: Vec<MapMeta>,
    pub pairs: Vec<PairMeta>,
    pub limits: Limits,
    pub estimated_map_memory: u64,
    pub cpus: u32,
    /// The host the plan was made for.
    pub target: TargetInfo,
    /// Covers the script, limits, probes and host; `run --approved HASH`
    /// refuses to start unless it still matches.
    pub hash: String,
}

/// A pair in a plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairMeta {
    pub name: String,
    /// `pair nested`.
    pub nested: bool,
    /// One per key part, such as `int` or `string[16]`.
    pub key_types: Vec<String>,
    /// The names of the values it keeps.
    pub keeps: Vec<String>,
    /// How many `NAME:end` blocks it has.
    pub handlers: u32,
    pub start: Vec<String>,
    pub end: Vec<String>,
}

/// Which machine a plan is for, from its `uname`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetInfo {
    pub hostname: String,
    pub kernel: String,
    pub arch: String,
}

/// Proptest strategies for protocol values, for the tests of anything that
/// takes them.
#[cfg(test)]
pub(crate) mod strategies {
    use proptest::prelude::*;

    use super::*;

    /// Any value, with tuples nested a little.
    pub fn value() -> impl Strategy<Value = Value> {
        let bytes = || prop::collection::vec(any::<u8>(), 0..16);
        let leaf = prop_oneof![
            any::<i64>().prop_map(Value::Int),
            any::<u64>().prop_map(Value::Uint),
            bytes().prop_map(Value::Str),
            bytes().prop_map(Value::Bytes),
            (
                prop::collection::vec(any::<String>(), 0..4),
                any::<Option<String>>()
            )
                .prop_map(|(frames, lost)| Value::Stack { frames, lost }),
        ];
        leaf.prop_recursive(2, 8, 4, |inner| {
            prop::collection::vec(inner, 0..4).prop_map(Value::Tuple)
        })
    }

    pub fn buckets() -> impl Strategy<Value = Vec<Bucket>> {
        prop::collection::vec(
            (0u32..70, any::<u64>()).prop_map(|(index, count)| Bucket { index, count }),
            0..8,
        )
    }

    pub fn aggregate() -> impl Strategy<Value = Aggregate> {
        prop_oneof![
            any::<u64>().prop_map(Aggregate::Count),
            value().prop_map(Aggregate::Sum),
            value().prop_map(Aggregate::Min),
            value().prop_map(Aggregate::Max),
            value().prop_map(Aggregate::Value),
            any::<u64>().prop_map(Aggregate::Age),
            (value(), any::<u64>()).prop_map(|(average, count)| Aggregate::Avg { average, count }),
            (any::<u64>(), value(), value()).prop_map(|(count, average, total)| {
                Aggregate::Stats {
                    count,
                    average,
                    total,
                }
            }),
            buckets().prop_map(Aggregate::Hist),
            (
                any::<u64>(),
                prop::collection::vec((any::<u64>(), any::<String>(), value()), 0..4)
            )
                .prop_map(|(interval, points)| Aggregate::Tseries {
                    interval,
                    points: points
                        .into_iter()
                        .map(|(start, time, value)| Point { start, time, value })
                        .collect(),
                }),
            (any::<(i64, i64, i64)>(), buckets()).prop_map(|((min, max, step), buckets)| {
                Aggregate::Lhist {
                    linear: Linear { min, max, step },
                    buckets,
                }
            }),
            (any::<(u64, u32, u32, u64)>(), buckets()).prop_map(
                |((factor, low, high, steps), buckets)| Aggregate::Llhist {
                    log: LogLinear {
                        factor,
                        low,
                        high,
                        steps,
                    },
                    buckets,
                }
            ),
        ]
    }
}

#[cfg(test)]
mod props {
    use proptest::prelude::*;

    use super::strategies::aggregate;
    use super::*;

    // Linear shapes the checker accepts: a positive step and `min < max`,
    // with few enough buckets to walk.
    fn linear() -> impl Strategy<Value = Linear> {
        (any::<i64>(), 1i64..1 << 40, 1u32..200).prop_map(|(min, step, buckets)| {
            let max = min.saturating_add(step.saturating_mul(i64::from(buckets)));
            Linear { min, max, step }
        })
    }

    fn log_linear() -> impl Strategy<Value = LogLinear> {
        (2u64..20, 0u32..12, 0u32..6, 1u64..64).prop_map(|(factor, low, span, steps)| LogLinear {
            factor,
            low,
            high: low + span,
            steps,
        })
    }

    // Checks that consecutive buckets meet with no gap or overlap, that only
    // the first is open below and only the last open above.
    fn assert_contiguous(ranges: &[(Option<i128>, Option<i128>)]) -> Result<(), TestCaseError> {
        let last = ranges.len() - 1;
        for (i, &(low, high)) in ranges.iter().enumerate() {
            prop_assert_eq!(low.is_none(), i == 0, "bucket {} of {:?}", i, ranges);
            prop_assert_eq!(high.is_none(), i == last, "bucket {} of {:?}", i, ranges);
            if let (Some(low), Some(high)) = (low, high) {
                prop_assert!(low <= high, "bucket {} of {:?}", i, ranges);
            }
            if i > 0 {
                prop_assert_eq!(
                    ranges[i - 1].1.map(|h| h + 1),
                    low,
                    "bucket {} of {:?}",
                    i,
                    ranges
                );
            }
        }
        Ok(())
    }

    // A shape whose last bound is near the top of a u64, where stepping
    // past it once overflowed.
    #[test]
    fn log_linear_bounds_stop_before_overflowing() {
        let log = LogLinear {
            factor: 19,
            low: 9,
            high: 14,
            steps: 2,
        };
        let bounds = log.bounds();
        assert!(bounds.windows(2).all(|w| w[0] < w[1]), "{bounds:?}");
        assert_eq!(bounds.last(), Some(&19u64.pow(15)));
    }

    proptest! {
        #[test]
        fn hist_buckets_meet(index in 0u32..65) {
            let (low, high) = Bucket { index, count: 0 }.range();
            prop_assert!(low <= high);
            let (next, _) = Bucket { index: index + 1, count: 0 }.range();
            prop_assert_eq!(high + 1, next);
        }

        #[test]
        fn linear_buckets_meet(linear in linear()) {
            let buckets = (linear.max - linear.min) / linear.step + 2;
            let ranges: Vec<_> = (0..buckets as u32 + 1).map(|i| linear.range(i)).collect();
            // The bucket after the last repeats it, both open above.
            prop_assert_eq!(ranges[ranges.len() - 1], ranges[ranges.len() - 2]);
            assert_contiguous(&ranges[..ranges.len() - 1])?;
        }

        #[test]
        fn log_linear_buckets_meet(log in log_linear()) {
            let bounds = log.bounds();
            prop_assert!(bounds.windows(2).all(|w| w[0] < w[1]), "{:?}", bounds);
            prop_assert!(bounds.len() <= LogLinear::MAX_BOUNDS + 1);
            if bounds.is_empty() {
                return Ok(());
            }
            let ranges: Vec<_> = (0..=bounds.len() as u32).map(|i| log.range(i)).collect();
            assert_contiguous(&ranges)?;
        }

        // Shapes from a confused peer don't panic or run away.
        #[test]
        fn any_log_linear_shape_is_safe(log in any::<(u64, u32, u32, u64)>()) {
            let (factor, low, high, steps) = log;
            let log = LogLinear { factor, low, high, steps };
            prop_assert!(log.bounds().len() <= LogLinear::MAX_BOUNDS + 1);
            let _ = log.range(0);
            let _ = log.range(u32::MAX);
        }

        #[test]
        fn dividing_by_one_changes_nothing(aggregate in aggregate()) {
            prop_assert_eq!(aggregate.clone().divided_by(1), aggregate);
        }

        #[test]
        fn dividing_never_grows(aggregate in aggregate(), by in 1u64..1 << 20) {
            let before = aggregate.magnitude();
            let after = aggregate.divided_by(by).magnitude();
            prop_assert!(after.abs() <= before.abs(), "{} became {}", before, after);
        }
    }
}
