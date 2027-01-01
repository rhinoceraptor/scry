//! The messages from `runtime` to `output`, and the request and replies
//! between the local side and an agent.
//!
//! The runtime never prints. It reports what happened as [`Message`]s, and
//! `output` turns them into text or JSON. In a local run they are passed by
//! function call. In remote mode, an agent on the traced host runs the
//! request, and the same messages are sent back over SSH as [`wire`] frames.
//! This is why they are plain data that serde can encode, and why the protocol
//! has a version.

pub mod wire;

use std::cell::Cell;
use std::time::Duration;

use serde::de::Error;
use serde::{Deserialize, Deserializer, Serialize};

use crate::syntax::diagnostic::{Diagnostic, Severity};

/// The protocol version, which is the version of scry itself. Both sides must
/// be the same release.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Message {
    /// A problem found before the run that makes its results incomplete, such
    /// as a kernel that loses events. `code` is stable, like the code of a
    /// diagnostic.
    Warning { code: String, message: String },
    /// Every probe is attached, and counting has started.
    Started {
        version: String,
        /// The name of each probe as in a script, such as
        /// `tracepoint:CATEGORY:NAME`.
        probes: Vec<String>,
        maps: Vec<MapMeta>,
        /// The script's `printf` formats. [`Message::Printf`] indexes into
        /// this.
        formats: Vec<String>,
        limits: Limits,
        /// The estimated kernel memory used by the maps, in bytes.
        estimated_map_memory: u64,
        /// Processes that the probes ignore: scry itself and the processes
        /// that started it, so that it doesn't trace its own work.
        excluded: Vec<Process>,
        /// The only process that kernel probes trace, from `-p`.
        only: Option<u32>,
    },
    /// A `printf` ran in the kernel. `format` is an index into the formats in
    /// [`Message::Started`]. There is one value per conversion.
    Printf { format: u32, args: Vec<Value> },
    /// An `errorf()` or `warnf()` ran. This is like [`Message::Printf`], but
    /// is shown to the user separately from the results. The run continues.
    Report {
        report: Report,
        format: u32,
        args: Vec<Value>,
    },
    /// The probes are being detached, which takes the kernel a moment for each
    /// one. This is only sent if there are enough of them for the user to
    /// notice the wait.
    Detaching { probes: u32 },
    /// The contents of a map after the probes have stopped.
    Map(MapSnapshot),
    /// What a pair couldn't match. This is sent at the end, with the maps.
    Pair(PairStats),
    /// The run is over.
    Finished {
        reason: StopReason,
        elapsed: Duration,
        /// How many events (from `printf` or `exit()`) were lost because the
        /// ring buffer was full.
        lost_events: u64,
        /// How many `printf` events an agent dropped because the connection to
        /// the local side couldn't keep up.
        dropped_events: u64,
        /// How many loops reached their limit on passes before their end.
        cut_loops: u64,
    },
}

/// Where in the script an `errorf()` or `warnf()` is, and which of the two it
/// is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub severity: Severity,
    pub file: String,
    pub line: u32,
}

/// How many of a pair's starts and ends didn't become a duration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairStats {
    pub name: String,
    /// Whether this is the report from the end of the run, rather than one
    /// from `print(open(NAME))`.
    pub stopped: bool,
    /// Starts that don't have an end yet.
    pub open: u64,
    /// Starts for a key that was already open. Each replaced the earlier one.
    pub restarted: u64,
    /// Ends for a key with no open start.
    pub unmatched: u64,
    /// Starts that couldn't be recorded because the map was full.
    pub dropped: u64,
    /// Starts of a nested pair for a key that already had the most open starts
    /// allowed.
    pub too_deep: u64,
}

/// A process, by ID and name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Process {
    pub pid: u32,
    /// The kernel's name for the process (`comm`), as untrusted raw bytes.
    pub name: Vec<u8>,
}

/// A map's name and the types of its key parts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapMeta {
    /// As written in the script: `@` or `@name`.
    pub name: String,
    /// One per key part, such as `int` or `string[16]`.
    pub key_types: Vec<String>,
    /// The type of the values as written in a script: `count()`, `sum(int)`,
    /// `min(uint)` and so on.
    pub value: String,
    /// The kind of map in the kernel. This is the name used to declare it in a
    /// script, such as `lruhash`, or `array` or `percpuarray` for a map with
    /// no key.
    pub kind: String,
    /// The most entries that the map holds. In a histogram, each bucket of a
    /// key takes one.
    pub max_entries: u32,
    /// Whether the kind and size are declared in the script.
    pub declared: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapSnapshot {
    pub name: String,
    pub entries: Vec<MapEntry>,
    /// How many events couldn't be counted because an insert failed, usually
    /// because the map was full.
    pub failed_updates: u64,
    /// Whether the kernel evicted entries to make room for others, which only
    /// happens in maps declared as `lruhash` or `percpulruhash`. While probes
    /// are running, this can miss a few evictions.
    pub evicted: bool,
    /// The number that the values were divided by, if `normalize()` was used.
    pub divided_by: Option<u64>,
}

/// A key and its value, merged across CPUs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapEntry {
    /// One value per key part. Empty for a map with no key.
    pub key: Vec<Value>,
    pub value: Aggregate,
}

/// The value of a map entry. All the entries of a map have the same kind of
/// value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Aggregate {
    Count(u64),
    Sum(Value),
    Min(Value),
    Max(Value),
    /// The mean, rounded toward zero, and the number of values.
    Avg {
        average: Value,
        count: u64,
    },
    /// The number of values, their mean rounded toward zero, and their total.
    Stats {
        count: u64,
        average: Value,
        total: Value,
    },
    /// The buckets that have counts, in order.
    Hist(Vec<Bucket>),
    /// The buckets of a linear histogram that have counts, in order. See
    /// [`Linear::range`] for the range of each.
    Lhist {
        linear: Linear,
        buckets: Vec<Bucket>,
    },
    /// The buckets of a log-linear histogram that have counts, in order. See
    /// [`LogLinear::range`] for the range of each.
    Llhist {
        log: LogLinear,
        buckets: Vec<Bucket>,
    },
    /// The intervals of a time series that have values, in order.
    Tseries {
        /// The length of each interval in nanoseconds.
        interval: u64,
        points: Vec<Point>,
    },
    /// The value last assigned.
    Value(Value),
    /// How long ago an open pair started, in nanoseconds.
    Age(u64),
}

/// A histogram bucket and the number of values in it. Bucket 0 holds negative
/// values, bucket 1 holds zero, and any later bucket `k` holds values from
/// `2^(k-2)` to `2^(k-1) - 1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bucket {
    pub index: u32,
    pub count: u64,
}

/// The most buckets that an `lhist()` or `llhist()` can have between its
/// smallest and largest bounds. This is also the most intervals that a
/// `tseries()` can keep.
pub const MAX_HIST_BUCKETS: u64 = 1000;

impl Bucket {
    /// The last bucket of a `hist()`, which holds values from `2^63` up.
    const LAST: u32 = 65;

    /// The smallest and largest value in the bucket. These are signed so that
    /// bucket 0 can start at `i64::MIN`.
    pub fn range(&self) -> (i128, i128) {
        match self.index {
            0 => (i64::MIN.into(), -1),
            1 => (0, 0),
            k => (1i128 << (k - 2), (1i128 << (k - 1)) - 1),
        }
    }
}

/// The value for one interval of a `tseries()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Point {
    /// The start of the interval, in nanoseconds since the Unix epoch.
    pub start: u64,
    /// The start of the interval in the traced host's local time.
    pub time: String,
    pub value: Value,
}

/// The bounds of a linear histogram. The buckets between `min` and `max` are
/// `step` wide. There is one more bucket for values below `min`, and one for
/// values of `max` and above.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Linear {
    pub min: i64,
    pub max: i64,
    pub step: i64,
}

impl Linear {
    /// The number of buckets between `min` and `max`. `min` must be below
    /// `max`, and `step` above 0.
    pub fn buckets(&self) -> u64 {
        let width = i128::from(self.max) - i128::from(self.min);
        (width as u128).div_ceil(self.step as u128) as u64
    }

    /// The smallest and largest value in a bucket. Bucket 0 has no smallest
    /// value and the last bucket has no largest, and for those this is `None`.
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
/// `factor^low` to `factor^(high + 1)` is split into buckets that are
/// `factor^(m + 1) / steps` wide, which makes their bounds round numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogLinear {
    pub factor: u64,
    pub low: u32,
    pub high: u32,
    pub steps: u64,
}

impl LogLinear {
    /// The most bounds that [`LogLinear::bounds`] returns, whatever shape an
    /// agent sends.
    const MAX_BOUNDS: usize = 10_000;

    /// Returns the start of each bucket after the first, smallest first.
    /// Bucket 0 holds values below `factor^low`, bucket `i` holds values from
    /// `bounds[i - 1]` up to the next bound, and the last bucket holds values
    /// of `factor^(high + 1)` and above.
    ///
    /// The checker refuses shapes whose bounds don't fit in an `i64` or whose
    /// widths aren't whole numbers. For those, this returns only some of the
    /// bounds.
    pub fn bounds(&self) -> Vec<u64> {
        let mut bounds = Vec::new();
        if self.factor < 2 || self.steps == 0 || self.low > self.high {
            return bounds;
        }
        for m in self.low..=self.high {
            let start = self.factor.checked_pow(m);
            let end = start.and_then(|start| start.checked_mul(self.factor));
            let (Some(start), Some(end)) = (start, end) else {
                return bounds;
            };
            let width = end / self.steps;
            if width == 0 {
                return bounds;
            }
            // Add the start of this power's range, then every multiple of the
            // width above it, up to the start of the next power's. Near the
            // top of a u64 the next multiple can overflow, which ends the
            // range in the same way as reaching `end`.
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
        if let Some(last) = self.factor.checked_pow(self.high.saturating_add(1)) {
            bounds.push(last);
        }
        bounds
    }

    /// The smallest and largest value in a bucket. Bucket 0 has no smallest
    /// value and the last bucket has no largest, and for those this is `None`.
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
    /// Whether a histogram has a shape that the checker allows, and only
    /// buckets that exist in that shape. The code that labels and draws
    /// buckets relies on this, so replies from an agent have to be checked.
    /// This is true for everything other than histograms.
    pub fn has_valid_buckets(&self) -> bool {
        let (buckets, last) = match self {
            Aggregate::Hist(buckets) => (buckets, u64::from(Bucket::LAST)),
            Aggregate::Lhist { linear, buckets } => {
                if linear.min >= linear.max
                    || linear.step <= 0
                    || linear.buckets() > MAX_HIST_BUCKETS
                {
                    return false;
                }
                // One more bucket holds the values of `max` and above.
                (buckets, linear.buckets() + 1)
            }
            Aggregate::Llhist { log, buckets } => {
                let bounds = log.bounds().len() as u64;
                if bounds == 0 || bounds > MAX_HIST_BUCKETS {
                    return false;
                }
                (buckets, bounds)
            }
            Aggregate::Count(_)
            | Aggregate::Sum(_)
            | Aggregate::Min(_)
            | Aggregate::Max(_)
            | Aggregate::Avg { .. }
            | Aggregate::Stats { .. }
            | Aggregate::Tseries { .. }
            | Aggregate::Value(_)
            | Aggregate::Age(_) => return true,
        };
        buckets.iter().all(|b| u64::from(b.index) <= last)
    }

    /// Divides the numbers in the value by `by`, rounding toward zero, for
    /// `normalize()`. This doesn't change the number of values in an `avg()`
    /// or `stats()`, or histograms, which can't be normalized.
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

    /// The single number that represents the value. `stats()`, histograms and
    /// ages don't have one.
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

    /// The number that entries are sorted by.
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

/// A value read from the kernel. Strings are raw bytes from traced processes,
/// so they may be invalid UTF-8 or contain anything at all. `output` decides
/// how to show them safely.
///
/// Integers are ordered numerically and strings bytewise, so that the output
/// is stable.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Value {
    Int(i64),
    Uint(u64),
    /// The bytes before the first NUL.
    Str(Vec<u8>),
    /// A stack trace, starting at the innermost frame. The traced host names
    /// each frame as well as it can, such as `vfs_read+0x12`. If the kernel
    /// couldn't record the stack, there are no frames and `lost` says why. The
    /// names come from the files of traced programs, so they are untrusted,
    /// like strings.
    Stack {
        frames: Vec<String>,
        lost: Option<String>,
    },
    /// Bytes from `buf()`, including any NULs.
    Bytes(Vec<u8>),
    /// The elements of a tuple, which are integers and strings.
    Tuple(#[serde(deserialize_with = "tuple_items")] Vec<Value>),
}

/// How deeply tuples can be nested in a value from another host. Scripts can't
/// nest them at all.
const MAX_TUPLE_DEPTH: u32 = 8;

// Reads the elements of a tuple, unless it is nested too deeply. Each level is
// a recursive call, both here and when the value is printed or dropped, so a
// hostile host could otherwise overflow the stack.
fn tuple_items<'de, D: Deserializer<'de>>(from: D) -> Result<Vec<Value>, D::Error> {
    thread_local! {
        static DEPTH: Cell<u32> = const { Cell::new(0) };
    }
    let depth = DEPTH.get();
    if depth == MAX_TUPLE_DEPTH {
        return Err(D::Error::custom("tuples are nested too deeply"));
    }
    DEPTH.set(depth + 1);
    let items = Vec::deserialize(from);
    DEPTH.set(depth);
    items
}

/// The limits of a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    /// The run stops after this long. If it is `None`, the run continues until
    /// a signal, `exit()` or another limit.
    pub duration: Option<Duration>,
    /// How many entries each keyed map can hold.
    pub map_entries: u32,
    /// The run is refused if the maps are estimated to need more kernel
    /// memory than this, in bytes.
    pub max_map_memory: u64,
    /// The run stops after printing this many `printf` events.
    pub max_events: u64,
    /// The script is refused if it attaches to more probes than this, which is
    /// easy to do with a wildcard.
    pub max_probes: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    /// The time limit ran out.
    TimeLimit,
    /// There were no probes or intervals to wait for, and there was no time
    /// limit.
    NothingToTrace,
    /// We received a signal, such as SIGINT from Ctrl-C.
    Signal { name: String },
    /// The script called `exit()`.
    Exit,
    /// The script printed `Limits::max_events` events.
    EventLimit,
    /// An agent lost its connection to the local side. Either its input was
    /// closed, or it received nothing for [`LINK_TIMEOUT`].
    Disconnected,
    /// The command started with `-c` exited with this code, or was killed by
    /// this signal.
    CommandExited {
        code: Option<i32>,
        signal: Option<String>,
    },
}

/// The first frame sent by an agent, before it reads anything. It lets the
/// local side stop early if the two binaries aren't the same version, so its
/// format must never change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    pub version: String,
}

impl Hello {
    /// The hello sent by this binary.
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
    /// The files imported by the script, in the order the parser reaches them.
    pub imports: Vec<Import>,
    /// The script's arguments, starting with `$1`.
    pub params: Vec<String>,
    /// Only trace this process, from `-p`.
    pub pid: Option<u32>,
    /// Start this command with `sh -c`, only trace that process, and stop when
    /// it exits, from `-c`. This is only for local runs. Agents refuse it.
    pub command: Option<String>,
    pub limits: Limits,
    /// Also trace scry's own processes, which are left out by default.
    pub include_self: bool,
    /// Record the frames of user stacks by build ID and file offset, from
    /// `--build-ids`, so that they can be named after their process exits.
    pub build_ids: bool,
    /// For a run, the plan hash from an earlier `check`. The run is refused if
    /// its own plan has a different hash.
    pub approved: Option<String>,
}

/// A file imported by a script.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Import {
    /// Its path as shown in errors. Only the local side reads the file.
    pub name: String,
    pub text: String,
}

/// What an agent should do. Only [`Action::Run`] and [`Action::Check`] use the
/// script.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action {
    /// Compile, load, attach and report.
    Run,
    /// Only compile the script, and report what a run would do.
    Check,
    /// List the probes that match `pattern`, with their arguments if `args` is
    /// set.
    Probes { pattern: Option<String>, args: bool },
    /// Check whether the host can be traced.
    Doctor,
}

/// A message from the local side to an agent after the [`Request`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Control {
    /// Stop the run as if by a local Ctrl-C, and send the results.
    Stop,
    /// Shows the agent that the local side is still there. This is sent every
    /// [`PING_INTERVAL`], and an agent that receives nothing for
    /// [`LINK_TIMEOUT`] stops. It is needed because a connection can go quiet
    /// without closing, for example when a laptop sleeps.
    Ping,
}

/// How often the local side sends [`Control::Ping`].
pub const PING_INTERVAL: Duration = Duration::from_secs(5);

/// How long an agent waits without receiving anything from the local side
/// before it stops the run, as if its input had closed.
pub const LINK_TIMEOUT: Duration = Duration::from_secs(30);

/// The replies to a [`Request`], in order. The last one is always
/// [`Reply::Done`] or [`Reply::Failed`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reply {
    /// A warning or error about the script, to be shown with the line that it
    /// is about.
    Diagnostic(Diagnostic),
    /// What a run would do, for [`Action::Check`].
    Plan(Plan),
    /// The probes found, for [`Action::Probes`].
    Probes(Vec<ProbeInfo>),
    /// What `doctor` found, for [`Action::Doctor`].
    Doctor(Vec<DoctorCheck>),
    /// A message from the run, for [`Action::Run`].
    Message(Message),
    /// The request failed. `diagnosed` is true if the [`Reply::Diagnostic`]
    /// just before this already explains why, for example for a script error.
    Failed {
        code: String,
        message: String,
        diagnosed: bool,
    },
    Done,
}

/// The result of one of the checks made by `doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorCheck {
    /// The short, stable name of the check, such as `kernel` or `privileges`.
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CheckStatus {
    Ok,
    /// Tracing works, but some features may not.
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

/// A probe, named as in a script, such as `tracepoint:sched:sched_switch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeInfo {
    pub name: String,
    /// Its arguments, if they were requested.
    pub args: Option<Vec<ProbeArg>>,
    /// Its return value, called `retval`, if the arguments were requested and
    /// the probe has a return value.
    pub retval: Option<ProbeArg>,
}

/// An argument of a probe, which a script reads as `args.NAME`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeArg {
    pub name: String,
    /// The C type declared by the kernel.
    pub c_type: String,
    /// The type that a script sees, such as `int` or `string[16]`, or the
    /// reason why the argument can't be read yet.
    pub ty: String,
}

/// The result of `check`: what a run would attach and allocate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    /// The script's arguments.
    pub params: Vec<String>,
    /// The only process that kernel probes trace, from `-p`.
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
    /// A hash of the script, limits, probes and host. `run --approved HASH`
    /// refuses to start unless it still matches.
    pub hash: String,
}

/// A pair in a plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairMeta {
    pub name: String,
    /// Whether it is declared as `pair nested`.
    pub nested: bool,
    /// One per key part, such as `int` or `string[16]`.
    pub key_types: Vec<String>,
    /// The names of the values that it keeps.
    pub keeps: Vec<String>,
    /// How many `NAME:end` blocks it has.
    pub handlers: u32,
    pub start: Vec<String>,
    pub end: Vec<String>,
}

/// The machine that a plan is for, from `uname`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetInfo {
    pub hostname: String,
    pub kernel: String,
    pub arch: String,
}

/// Proptest strategies for protocol values, shared by the tests of everything
/// that uses them.
#[cfg(test)]
pub(crate) mod strategies {
    use proptest::prelude::*;

    use super::*;

    /// Generates any value, including tuples nested a few levels deep.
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

    // Generates linear shapes that the checker accepts: a positive step,
    // `min < max`, and few enough buckets to go through all of them.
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

    // Checks that consecutive buckets have no gap or overlap, that only the
    // first has no lower bound, and that only the last has no upper bound.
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

    // The last bound of this shape is near the top of a u64, where the step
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
            // A bucket index past the last one gives the last bucket's range.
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

        // Shapes that a broken agent might send don't cause a panic or an
        // endless loop.
        #[test]
        fn log_linear_shapes_at_the_limits_are_safe(
            factor in prop::sample::select(vec![0, 1, 2, 10, u64::MAX]),
            low in prop::sample::select(vec![0, 1, 63, u32::MAX - 1, u32::MAX]),
            high in prop::sample::select(vec![0, 1, 63, u32::MAX - 1, u32::MAX]),
            steps in prop::sample::select(vec![0, 1, 2, u64::MAX]),
        ) {
            let log = LogLinear { factor, low, high, steps };
            prop_assert!(log.bounds().len() <= LogLinear::MAX_BOUNDS + 1);
        }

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
