//! Statements that change maps: assignments and aggregates, `clear()` and the
//! like, and `delete()`.

use super::*;

// The functions whose results can only be stored in a map.
pub(super) const AGGREGATES: [&str; 10] = [
    "count", "sum", "min", "max", "avg", "stats", "hist", "lhist", "llhist", "tseries",
];

/// The shortest interval of a `tseries()`, in nanoseconds. Times are shown
/// with milliseconds.
const MIN_SERIES_INTERVAL: i64 = 1_000_000;

pub(super) fn aggregate_outside_assignment(name: &str, span: Span) -> Diagnostic {
    let example = if name == "count" { "" } else { "x" };
    Diagnostic::new(
        Code::Unsupported,
        span,
        format!("`{name}()` can only be assigned to a map, as in `@[comm] = {name}({example})`"),
    )
}

// Returns only the name of the function, such as `sum()`, for messages.
pub(super) fn aggregate_name(value: MapValue) -> &'static str {
    match value {
        MapValue::Count => "`count()`",
        MapValue::Sum { .. } => "`sum()`",
        MapValue::Min { .. } => "`min()`",
        MapValue::Max { .. } => "`max()`",
        MapValue::Avg { .. } => "`avg()`",
        MapValue::Stats { .. } => "`stats()`",
        MapValue::Hist { .. } => "`hist()`",
        MapValue::Lhist { .. } => "`lhist()`",
        MapValue::Llhist { .. } => "`llhist()`",
        MapValue::Tseries { .. } => "`tseries()`",
        MapValue::Value { .. } => "assigned",
        MapValue::Str { .. } => "string",
        MapValue::Tuple(_) => "tuple",
    }
}

impl Checker<'_> {
    // Checks `@map[keys] = value`, which stores a value that probes can read.
    pub(super) fn assign_map(
        &mut self,
        name: &Option<String>,
        keys: &[ast::Expr],
        place_span: Span,
        value: &ast::Expr,
        span: Span,
    ) -> Result<TypedStmt, Diagnostic> {
        if self.context.in_userspace() {
            return Err(unsupported(
                span,
                "maps can only be updated in kernel probes so far",
            ));
        }
        let keys = keys
            .iter()
            .map(|key| self.expr(key))
            .collect::<Result<Vec<_>, _>>()?;
        // Create the map before checking the value, so that the value can read
        // it, as in `@calls[tid] = @calls[tid] + 1`. The type of the map's
        // values is known once the value has been checked.
        let created = !self.maps.iter().any(|m| &m.name == name);
        if created {
            self.map(
                name,
                &keys,
                MapValue::Value { signed: false },
                place_span,
                value.span,
            )?;
        }
        let typed = self.expr(value)?;
        let map_value = match typed.ty {
            Type::Int { signed } => MapValue::Value { signed },
            Type::Str { len } => MapValue::Str { len },
            Type::Tuple(elements) => MapValue::Tuple(elements),
            other => {
                return Err(unsupported(
                    value.span,
                    format!(
                        "maps can only hold integers, strings and tuples, but this is {}",
                        other.describe()
                    ),
                ));
            }
        };
        if created && let Some(info) = self.maps.iter_mut().find(|m| &m.name == name) {
            info.value = map_value;
        }
        let map = self.map(name, &keys, map_value, place_span, value.span)?;
        Ok(TypedStmt::Update {
            map,
            keys,
            value: Some(typed),
            span,
        })
    }

    // Reads the shape of `llhist(x, factor, low, high, steps)` from the four
    // constants after the value.
    pub(super) fn llhist(
        &mut self,
        signed: bool,
        limits: &[ast::Expr],
    ) -> Result<MapValue, Diagnostic> {
        let [factor, low, high, steps] = limits else {
            unreachable!("llhist has four limits")
        };
        let factor_value = self.constant(factor, "`llhist()`'s factor")?;
        let low_value = self.constant(low, "`llhist()`'s lowest power")?;
        let high_value = self.constant(high, "`llhist()`'s highest power")?;
        let steps_value = self.constant(steps, "`llhist()`'s buckets per power")?;
        let refuse =
            |span: Span, message: String| Err(Diagnostic::new(Code::TypeMismatch, span, message));
        if factor_value < 2 {
            return refuse(
                factor.span,
                "`llhist()`'s factor must be at least 2".to_string(),
            );
        }
        if low_value < 0 || low_value > high_value {
            return refuse(
                low.span.to(high.span),
                "`llhist()`'s powers must be 0 or more, the lowest first".to_string(),
            );
        }
        if steps_value < 1 {
            return refuse(
                steps.span,
                "`llhist()` needs at least 1 bucket per power".to_string(),
            );
        }
        let (factor_value, steps_value) = (factor_value as u64, steps_value as u64);
        let power = |p: i64| {
            u32::try_from(p + 1)
                .ok()
                .and_then(|p| factor_value.checked_pow(p))
        };
        if power(high_value).is_none_or(|top| top > i64::MAX as u64) {
            return refuse(
                high.span,
                format!(
                    "{factor_value} to the power {} doesn't fit a 64-bit integer",
                    high_value + 1
                ),
            );
        }
        let first = power(low_value).expect("below the highest power");
        if first % steps_value != 0 {
            return refuse(
                steps.span,
                format!(
                    "`llhist()`'s buckets per power must divide {first}, {factor_value} to the power {}, so every bucket is a whole number wide",
                    low_value + 1
                ),
            );
        }
        let log = LogLinear {
            factor: factor_value,
            low: low_value as u32,
            high: high_value as u32,
            steps: steps_value,
        };
        let buckets = log.bounds().len() as u64 + 1;
        if buckets > MAX_HIST_BUCKETS {
            return refuse(
                steps.span,
                format!(
                    "`llhist()` would have {buckets} buckets, more than {MAX_HIST_BUCKETS}; use fewer powers or fewer buckets per power"
                ),
            );
        }
        Ok(MapValue::Llhist { signed, log })
    }

    // Reads the shape of `tseries(x, interval, intervals, keeps)` from the
    // arguments after the value.
    pub(super) fn tseries(
        &mut self,
        signed: bool,
        limits: &[ast::Expr],
    ) -> Result<MapValue, Diagnostic> {
        let (interval, intervals) = (&limits[0], &limits[1]);
        let interval_value = self.constant(interval, "`tseries()`'s interval")?;
        if interval_value < MIN_SERIES_INTERVAL {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                interval.span,
                "`tseries()`'s interval must be at least 1ms",
            )
            .with_note("a plain number is nanoseconds; write `100ms` or `1s`"));
        }
        let intervals_value = self.constant(intervals, "`tseries()`'s number of intervals")?;
        if !(1..=MAX_HIST_BUCKETS as i64).contains(&intervals_value) {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                intervals.span,
                format!("`tseries()` keeps from 1 to {MAX_HIST_BUCKETS} intervals"),
            ));
        }
        let keeps = match limits.get(2) {
            None => SeriesValue::Last,
            Some(expr) => {
                let named = SeriesValue::ALL
                    .into_iter()
                    .find(|k| matches!(&expr.kind, ExprKind::Str(text) if text == k.name()));
                named.ok_or_else(|| {
                    Diagnostic::new(
                        Code::TypeMismatch,
                        expr.span,
                        "`tseries()` keeps the \"last\", \"sum\", \"min\" or \"max\" of each interval",
                    )
                })?
            }
        };
        Ok(MapValue::Tseries {
            signed,
            interval: interval_value as u64,
            intervals: intervals_value as u32,
            keeps,
        })
    }

    // Checks `print(@map)`, `clear(@map)` and the like. The script must also
    // update the map somewhere.
    pub(super) fn map_action(
        &mut self,
        action: &str,
        args: &[ast::Expr],
        span: Span,
    ) -> Result<TypedStmt, Diagnostic> {
        let (arg, top) = match (action, args) {
            ("print" | "trunc" | "normalize", [arg, top]) => (arg, Some(top)),
            ("normalize", _) => {
                return Err(Diagnostic::new(
                    Code::WrongArgCount,
                    span,
                    "`normalize()` takes a map and what to divide its values by, as in `normalize(@bytes, 1024)`",
                ));
            }
            (_, [arg]) => (arg, None),
            ("trunc", _) => {
                return Err(Diagnostic::new(
                    Code::WrongArgCount,
                    span,
                    "`trunc()` takes a map, and how many of its largest entries to keep, as in `trunc(@name, 10)`",
                ));
            }
            ("print", _) => {
                return Err(Diagnostic::new(
                    Code::WrongArgCount,
                    span,
                    "`print()` takes a value, or a map and how many of its largest entries to show, as in `print(@name)` or `print(@name, 10)`",
                ));
            }
            _ => {
                return Err(Diagnostic::new(
                    Code::WrongArgCount,
                    span,
                    format!("`{action}()` takes one map, as in `{action}(@name)`"),
                ));
            }
        };
        if let ExprKind::Call { name, args } = &arg.kind
            && name == "open"
            && action == "print"
        {
            return self.print_open(args, span);
        }
        let whole_map = matches!(&arg.kind, ExprKind::Map { keys, .. } if keys.is_empty());
        if action == "print" && top.is_none() && !whole_map {
            return self.print_value(arg, span);
        }
        let ExprKind::Map { name, keys } = &arg.kind else {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                arg.span,
                format!("`{action}()` takes a map, as in `{action}(@name)`"),
            ));
        };
        if !keys.is_empty() {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                arg.span,
                format!("`{action}()` takes a whole map, without a key"),
            ));
        }
        let Some(index) = self.maps.iter().position(|m| &m.name == name) else {
            return Err(Diagnostic::new(
                Code::UnknownName,
                arg.span,
                format!("unknown map `{}`", map_name(name)),
            )
            .with_note("a map exists once a probe assigns to it, as in `@name = count()`"));
        };
        let map = MapId(index);
        let top = match top {
            Some(top) => {
                let what = match action {
                    "print" => "how many entries `print()` shows",
                    "normalize" => "what `normalize()` divides by",
                    _ => "how many entries `trunc()` keeps",
                };
                let typed = self.int_expr(top, what)?;
                let count = is_constant(&typed).then(|| evaluate::evaluate(&typed, &[]) as i64);
                let Some(count @ 1..) = count else {
                    return Err(Diagnostic::new(
                        Code::TypeMismatch,
                        top.span,
                        format!("{what} must be a constant above 0"),
                    ));
                };
                Some(count as u64)
            }
            None => None,
        };
        // Strings and tuples can't be ranked by size, divided or set to zero.
        if matches!(
            self.maps[map.0].value,
            MapValue::Str { .. } | MapValue::Tuple(_)
        ) && matches!(action, "zero" | "trunc" | "normalize")
            && !(action == "trunc" && top.is_none())
        {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                args[0].span,
                format!(
                    "`{}` holds {}s, so `{action}()` can't work on it",
                    self.maps[map.0].display_name(),
                    aggregate_name(self.maps[map.0].value)
                ),
            ));
        }
        let keep = match (action, top) {
            ("print", _) => return Ok(TypedStmt::Print { map, top, span }),
            ("normalize", Some(by)) => {
                if self.maps[map.0].value.is_hist() {
                    return Err(Diagnostic::new(
                        Code::TypeMismatch,
                        args[0].span,
                        format!(
                            "`{}` is a histogram, whose counts can't be divided",
                            self.maps[map.0].display_name()
                        ),
                    ));
                }
                return Ok(TypedStmt::Normalize { map, by, span });
            }
            ("zero", _) => Keep::Keys,
            ("normalize", None) => unreachable!("normalize() always has a divisor"),
            (_, Some(top)) => Keep::Largest(top),
            (_, None) => Keep::Nothing,
        };
        Ok(TypedStmt::Clear { map, keep, span })
    }

    // Checks `delete(@map[keys])`.
    pub(super) fn delete(
        &mut self,
        args: &[ast::Expr],
        span: Span,
    ) -> Result<TypedStmt, Diagnostic> {
        let [arg] = args else {
            return Err(Diagnostic::new(
                Code::WrongArgCount,
                span,
                "`delete()` takes one map entry, as in `delete(@name[key])`",
            ));
        };
        let ExprKind::Map { name, keys } = &arg.kind else {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                arg.span,
                "`delete()` takes a map entry, as in `delete(@name[key])`",
            ));
        };
        if self.context.in_userspace() {
            return Err(unsupported(
                span,
                "`delete()` can only be used in probes so far",
            ));
        }
        let value = match self.maps.iter().find(|m| &m.name == name) {
            Some(existing) => existing.value,
            // The map is assigned further down. An earlier pass has found it,
            // or a later one will.
            None => match self.later_map(name) {
                Some(later) => later.value,
                None => {
                    let error = Diagnostic::new(
                        Code::UnknownName,
                        arg.span,
                        format!("unknown map `{}`", map_name(name)),
                    )
                    .with_note("no probe assigns to it, as in `@name[key] = count()`");
                    self.defer(error);
                    return Ok(TypedStmt::Delete {
                        map: MapId(usize::MAX),
                        keys: Vec::new(),
                        span,
                    });
                }
            },
        };
        let keys = keys
            .iter()
            .map(|key| self.expr(key))
            .collect::<Result<Vec<_>, _>>()?;
        // Check the key against the map's key types, as for an update.
        let map = self.map(name, &keys, value, arg.span, arg.span)?;
        self.maps[map.0].deleted = true;
        Ok(TypedStmt::Delete { map, keys, span })
    }
}
