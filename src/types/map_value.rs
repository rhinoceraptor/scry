//! What the script's maps hold.

use super::*;

/// An index into [`TypedScript::maps`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MapId(pub usize);

/// The name, key and value of a map, which are determined by its first use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapInfo {
    /// `None` for the anonymous map `@`.
    pub name: Option<String>,
    /// The type of each part of the key. This is empty for a map with no key,
    /// such as `@x`.
    pub key: Vec<Type>,
    pub value: MapValue,
    /// Where the map is first used, for notes in errors.
    pub span: Span,
    /// Whether a probe deletes from the map. If the map has no key, it is then
    /// a one-entry hash rather than an array, because deleting an entry from a
    /// hash removes it on every CPU.
    pub deleted: bool,
    /// The kind and size of the map, if the script declares them.
    pub declared: Option<(HashKind, u32)>,
}

impl MapInfo {
    /// The map's name as written in a script: `@` or `@name`.
    pub fn display_name(&self) -> String {
        map_name(&self.name)
    }
}

/// What the values of a map contain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapValue {
    /// The number of times the statement ran, from `count()`.
    Count,
    /// The total of the values, from `sum(x)`.
    Sum { signed: bool },
    /// The smallest value, from `min(x)`.
    Min { signed: bool },
    /// The largest value, from `max(x)`.
    Max { signed: bool },
    /// The mean of the values, rounded toward zero, from `avg(x)`.
    Avg { signed: bool },
    /// The count, mean and total of the values, from `stats(x)`. The map has
    /// the same layout as for `avg()`.
    Stats { signed: bool },
    /// How many values fell in each power-of-two bucket, from `hist(x)`.
    Hist { signed: bool },
    /// How many values fell in each bucket of width `step` from `min` up to
    /// `max`, from `lhist(x, min, max, step)`. The map has the same layout as
    /// for `hist()`. Bucket 0 is for values below `min`, followed by
    /// [`Linear::buckets`] buckets, and one for values of `max` and
    /// above.
    Lhist {
        signed: bool,
        min: i64,
        max: i64,
        step: i64,
    },
    /// How many values fell in each bucket of a log-linear histogram, from
    /// `llhist(x, factor, low, high, steps)`. The map has the same layout as
    /// for `hist()`. Bucket `i` has the values below
    /// [`LogLinear::bounds`]`[i]` that aren't below the previous bound.
    Llhist { signed: bool, log: LogLinear },
    /// One value for each of the last `intervals` intervals, each `interval`
    /// nanoseconds long, from `tseries(x, interval, intervals)`. The map has
    /// the same layout as for `hist()`, with a bucket for each interval. A
    /// bucket is reused after `intervals` intervals. It also stores the time
    /// of its last update, which shows whether it is left over from an earlier
    /// interval.
    Tseries {
        signed: bool,
        interval: u64,
        intervals: u32,
        keeps: SeriesValue,
    },
    /// The last value assigned, as in `@start[tid] = nsecs`. Unlike
    /// aggregates, it is shared by all CPUs, so a probe can read it.
    Value { signed: bool },
    /// The last string assigned, as in `@file[tid] = str(args.filename)`. It
    /// is shared by all CPUs, like [`MapValue::Value`]. `len` is the length of
    /// the longest string assigned.
    Str { len: usize },
    /// The last tuple assigned, shared by all CPUs, like [`MapValue::Value`].
    Tuple(&'static [Type]),
}

/// Which value a `tseries()` keeps for each interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeriesValue {
    Last,
    Sum,
    Min,
    Max,
}

impl SeriesValue {
    pub(super) const ALL: [SeriesValue; 4] = [
        SeriesValue::Last,
        SeriesValue::Sum,
        SeriesValue::Min,
        SeriesValue::Max,
    ];

    /// The name that selects it in a script.
    pub(super) fn name(self) -> &'static str {
        match self {
            SeriesValue::Last => "last",
            SeriesValue::Sum => "sum",
            SeriesValue::Min => "min",
            SeriesValue::Max => "max",
        }
    }
}

impl MapValue {
    /// Whether the map holds assigned values, which all CPUs share, rather
    /// than aggregates, which are kept separately for each CPU.
    pub fn is_assigned(self) -> bool {
        matches!(
            self,
            MapValue::Value { .. } | MapValue::Str { .. } | MapValue::Tuple(_)
        )
    }

    /// The type of the values as written in a script, such as `count()` or
    /// `sum(int)`.
    pub fn name(self) -> String {
        let (function, signed) = match self {
            MapValue::Count => return "count()".to_string(),
            MapValue::Sum { signed } => ("sum", signed),
            MapValue::Min { signed } => ("min", signed),
            MapValue::Max { signed } => ("max", signed),
            MapValue::Avg { signed } => ("avg", signed),
            MapValue::Stats { signed } => ("stats", signed),
            MapValue::Hist { signed } => ("hist", signed),
            MapValue::Lhist {
                signed,
                min,
                max,
                step,
            } => {
                let ty = Type::Int { signed }.name();
                return format!("lhist({ty}, {min}, {max}, {step})");
            }
            MapValue::Llhist { signed, log } => {
                let ty = Type::Int { signed }.name();
                return format!(
                    "llhist({ty}, {}, {}, {}, {})",
                    log.factor, log.low, log.high, log.steps
                );
            }
            MapValue::Tseries {
                signed,
                interval,
                intervals,
                keeps,
            } => {
                let ty = Type::Int { signed }.name();
                return format!("tseries({ty}, {interval}, {intervals}, {})", keeps.name());
            }
            MapValue::Value { signed } => return Type::Int { signed }.name().to_string(),
            MapValue::Str { len } => return Type::Str { len }.name(),
            MapValue::Tuple(elements) => return Type::Tuple(elements).name(),
        };
        format!("{function}({})", Type::Int { signed }.name())
    }

    /// Whether the values are signed. Counts are unsigned.
    pub fn is_signed(self) -> bool {
        match self {
            MapValue::Count | MapValue::Str { .. } | MapValue::Tuple(_) => false,
            MapValue::Sum { signed }
            | MapValue::Min { signed }
            | MapValue::Max { signed }
            | MapValue::Avg { signed }
            | MapValue::Stats { signed }
            | MapValue::Hist { signed }
            | MapValue::Lhist { signed, .. }
            | MapValue::Llhist { signed, .. }
            | MapValue::Tseries { signed, .. }
            | MapValue::Value { signed } => signed,
        }
    }

    /// Whether the map's kernel key also has a bucket, which it does for
    /// histograms and series.
    pub fn has_buckets(self) -> bool {
        self.is_hist() || matches!(self, MapValue::Tseries { .. })
    }

    /// Whether the map holds strings or tuples, whose size differs from map to
    /// map.
    pub fn is_raw(self) -> bool {
        matches!(self, MapValue::Str { .. } | MapValue::Tuple(_))
    }

    /// Whether the map is a histogram.
    pub fn is_hist(self) -> bool {
        matches!(
            self,
            MapValue::Hist { .. } | MapValue::Lhist { .. } | MapValue::Llhist { .. }
        )
    }

    // Combines two uses of the same map. If they use the same function, but
    // one value is signed and the other isn't, the result is signed.
    pub(super) fn unify(self, other: MapValue) -> Option<MapValue> {
        use MapValue::*;
        Some(match (self, other) {
            (Count, Count) => Count,
            (Sum { signed: a }, Sum { signed: b }) => Sum { signed: a || b },
            (Min { signed: a }, Min { signed: b }) => Min { signed: a || b },
            (Max { signed: a }, Max { signed: b }) => Max { signed: a || b },
            (Avg { signed: a }, Avg { signed: b }) => Avg { signed: a || b },
            (Stats { signed: a }, Stats { signed: b }) => Stats { signed: a || b },
            (Hist { signed: a }, Hist { signed: b }) => Hist { signed: a || b },
            (
                Lhist {
                    signed: a,
                    min,
                    max,
                    step,
                },
                Lhist {
                    signed: b,
                    min: min2,
                    max: max2,
                    step: step2,
                },
            ) if (min, max, step) == (min2, max2, step2) => Lhist {
                signed: a || b,
                min,
                max,
                step,
            },
            (
                Llhist { signed: a, log },
                Llhist {
                    signed: b,
                    log: log2,
                },
            ) if log == log2 => Llhist {
                signed: a || b,
                log,
            },
            (
                Tseries {
                    signed: a,
                    interval,
                    intervals,
                    keeps,
                },
                Tseries {
                    signed: b,
                    interval: interval2,
                    intervals: intervals2,
                    keeps: keeps2,
                },
            ) if (interval, intervals, keeps) == (interval2, intervals2, keeps2) => Tseries {
                signed: a || b,
                interval,
                intervals,
                keeps,
            },
            (Value { signed: a }, Value { signed: b }) => Value { signed: a || b },
            (Str { len: a }, Str { len: b }) => Str { len: a.max(b) },
            (Tuple(a), Tuple(b)) => {
                let Some(Type::Tuple(widened)) = Type::Tuple(a).widen(Type::Tuple(b)) else {
                    return None;
                };
                Tuple(widened)
            }
            _ => return None,
        })
    }
}

/// The numbers that a `stats()` map keeps for each key. In a loop through such
/// a map, the value is a tuple with these in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stat {
    Count,
    Avg,
    Total,
}

impl Stat {
    pub(super) const ALL: [Stat; 3] = [Stat::Count, Stat::Avg, Stat::Total];

    /// The name of the field in a script.
    pub(super) fn name(self) -> &'static str {
        match self {
            Stat::Count => "count",
            Stat::Avg => "avg",
            Stat::Total => "total",
        }
    }

    // The type of the number, given whether the map's values are signed.
    pub(super) fn ty(self, signed: bool) -> Type {
        match self {
            Stat::Count => Type::U64,
            Stat::Avg | Stat::Total => Type::Int { signed },
        }
    }

    pub(super) fn named(field: &str, span: Span) -> Result<Stat, Diagnostic> {
        let found = Stat::ALL.into_iter().find(|s| s.name() == field);
        found.ok_or_else(|| {
            Diagnostic::new(
                Code::UnknownName,
                span,
                format!("`stats()` values have no `.{field}`, only `.count`, `.avg` and `.total`"),
            )
        })
    }
}
