//! Messages from `runtime` to `output`.
//!
//! The runtime never prints. It reports what happened as [`Message`]s, and
//! `output` turns them into text or JSON. Locally they are passed by function
//! call. In remote mode the same messages will travel over SSH, which is why
//! they are plain data that serde can encode, and why they carry a version.

use std::time::Duration;

use serde::{Deserialize, Serialize};

/// The protocol version. Bump it on any change a peer would misread.
pub const VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Message {
    /// Every probe is attached and counting has begun.
    Started {
        version: u32,
        /// Each probe, written as in a script: `tracepoint:CATEGORY:NAME`.
        probes: Vec<String>,
        maps: Vec<MapMeta>,
        /// The script's `printf` formats. [`Message::Printf`] indexes into
        /// this.
        formats: Vec<String>,
        limits: Limits,
        /// The kernel memory the maps were estimated to take, in bytes.
        estimated_map_memory: u64,
    },
    /// A `printf` ran in the kernel. `format` indexes the formats in
    /// [`Message::Started`], and there is one value per conversion.
    Printf { format: u32, args: Vec<Value> },
    /// A map's contents after the probes were detached.
    Map(MapSnapshot),
    /// The run is over.
    Finished {
        reason: StopReason,
        elapsed: Duration,
        /// Events (`printf` or `exit()`) that were lost because the ring
        /// buffer was full.
        lost_events: u64,
    },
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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapSnapshot {
    pub name: String,
    pub entries: Vec<MapEntry>,
    /// Events that couldn't be counted because an insert failed, usually
    /// because the map was full.
    pub failed_updates: u64,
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
    /// The buckets that have counts, in order.
    Hist(Vec<Bucket>),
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

impl Aggregate {
    /// The number to sort entries by.
    pub fn magnitude(&self) -> i128 {
        let value = match self {
            Aggregate::Count(n) => return i128::from(*n),
            Aggregate::Hist(buckets) => return buckets.iter().map(|b| i128::from(b.count)).sum(),
            Aggregate::Sum(v) | Aggregate::Min(v) | Aggregate::Max(v) => v,
            Aggregate::Avg { average, .. } => average,
        };
        match value {
            Value::Int(n) => i128::from(*n),
            Value::Uint(n) => i128::from(*n),
            Value::Str(_) => 0,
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
}
