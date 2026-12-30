//! Loops: counted ones, which may be unrolled, and ones through a map.

use super::*;

#[derive(Clone, Copy)]
pub(super) enum LoopCounter {
    Constant(u64),
    // The variable with this index and type.
    Var(usize, Type),
    // The variable with this index, which holds an entry of a `stats()` map as
    // a tuple with every [`Stat`]. The flag says whether the values are
    // signed.
    Stats(usize, bool),
}

/// The most times that `for` loops can repeat a statement, where the passes of
/// nested loops are multiplied. For an unrolled loop, we generate code for
/// every pass. For other loops, the verifier follows every pass and keeps
/// track of the branches that it hasn't taken yet, and it gives up when there
/// are more than 8192 of them.
pub const MAX_LOOP_PASSES: u64 = 100;

/// The most passes of a loop that uses `bpf_loop`, whose body the verifier
/// only checks once, or of a loop in a `BEGIN`, `END` or `interval` block. In
/// a probe, every pass takes time for every event.
pub const MAX_LONG_LOOP_PASSES: u64 = 10_000;

impl Checker<'_> {
    // Checks `for $var in start..end { body }`. If the bounds are constant and
    // there are few enough passes, the loop is unrolled: its body is checked
    // and generated once for each value, with `$var` as a constant. Otherwise
    // it stays a loop.
    pub(super) fn for_loop(
        &mut self,
        var: &str,
        start: &ast::Expr,
        end: &ast::Expr,
        body: &ast::Block,
        span: Span,
    ) -> Result<Vec<TypedStmt>, Diagnostic> {
        let first = self.int_expr(start, "a loop's first value")?;
        let last = self.int_expr(end, "a loop's end")?;
        self.loop_var_is_new(var, span, "the loop's counter")?;
        let constant =
            |typed: &TypedExpr| is_constant(typed).then(|| evaluate::evaluate(typed, &[]) as i64);
        // Loops can have more passes if the verifier doesn't have to follow
        // each one, which is the case in userspace, and in the kernel with
        // `bpf_loop`.
        let userspace = self.context.in_userspace();
        let callback = !userspace && self.target.has_bpf_loop();
        let long = userspace || callback;
        let constant_passes = match (constant(&first), constant(&last)) {
            (Some(first), Some(last)) => Some((
                first,
                last,
                u64::try_from(last.saturating_sub(first)).unwrap_or(0),
            )),
            _ => None,
        };
        // A loop with constant bounds that is too long to unroll stays a loop,
        // if it can have that many passes.
        let unrollable = constant_passes.is_some_and(|(_, _, passes)| {
            self.unrolled.saturating_mul(passes) <= MAX_LOOP_PASSES || !long || self.in_loop
        });
        if let Some((first, last, passes)) = constant_passes.filter(|_| unrollable) {
            if self.unrolled.saturating_mul(passes) > MAX_LOOP_PASSES {
                return Err(Diagnostic::new(
                    Code::Unsupported,
                    start.span.to(end.span),
                    format!(
                        "this loop repeats its body {passes} times{}, but at most {MAX_LOOP_PASSES} are allowed",
                        if self.unrolled > 1 { " for each pass of the loops around it" } else { "" }
                    ),
                )
                .with_note("the kernel's verifier must see every loop end, and it follows each pass")
                .with_note(if long {
                    "a loop inside a loop whose bounds aren't constants is unrolled".to_string()
                } else {
                    "Linux 5.17 and later run loops of up to 10000 passes, through `bpf_loop`".to_string()
                }));
            }
            return self.unroll(var, first, last, body, span);
        }
        if let Some((_, _, passes)) = constant_passes
            && passes > MAX_LONG_LOOP_PASSES
        {
            return Err(Diagnostic::new(
                Code::Unsupported,
                start.span.to(end.span),
                format!(
                    "this loop repeats its body {passes} times, but at most {MAX_LONG_LOOP_PASSES} are allowed"
                ),
            )
            .with_note("each pass runs in the probe, for every event"));
        }
        if self.in_loop {
            let note = if long {
                "only the outer loop can run as a loop; an inner one must be unrolled, so it needs constant bounds".to_string()
            } else {
                format!(
                    "loops, nested ones multiplied, repeat a body at most {MAX_LOOP_PASSES} times, and this one could take them all"
                )
            };
            return Err(unsupported(
                start.span.to(end.span),
                "a loop inside a loop whose bounds aren't constants needs constant bounds",
            )
            .with_note(note));
        }
        let signed = first.ty.is_signed() || last.ty.is_signed();
        let ty = Type::Int { signed };
        let counter = self.hidden_var(&format!("for {var}"), ty, span);
        let end_var = self.hidden_var(&format!("for {var} end"), ty, span);
        let counters = vec![(var.to_string(), LoopCounter::Var(counter, ty))];
        let (typed, deepest) = self.loop_body(counters, body)?;
        // The limit also covers the unrolled loops around this one and in it.
        let max_passes = if long {
            MAX_LONG_LOOP_PASSES
        } else {
            MAX_LOOP_PASSES / deepest.max(1)
        };
        Ok(vec![TypedStmt::Loop {
            counter: Some(Counter {
                var: counter,
                end_var,
                start: first,
                end: last,
                signed,
                max_passes,
                callback,
            }),
            body: typed,
            span,
        }])
    }

    // Returns an error if a loop's variable is a script argument or is already
    // in use.
    fn loop_var_is_new(&self, var: &str, span: Span, what: &str) -> Result<(), Diagnostic> {
        if is_script_arg(var)
            || self.vars.iter().any(|v| v.name == var)
            || self.counters.iter().any(|(name, _)| name == var)
        {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                span,
                format!(
                    "`${}` is already in use; name {what} something else",
                    shown_var(var)
                ),
            ));
        }
        Ok(())
    }

    // Checks the body of a loop that isn't unrolled. `counters` are its
    // variables. Also returns the most times that the unrolled loops around it
    // and in it repeat a statement.
    fn loop_body(
        &mut self,
        counters: Vec<(String, LoopCounter)>,
        body: &ast::Block,
    ) -> Result<(Vec<TypedStmt>, u64), Diagnostic> {
        let before = self.var_states();
        let outer_counters = self.counters.len();
        self.counters.extend(counters);
        self.in_loop = true;
        self.loop_vars = self.vars.len();
        let outer_deepest = std::mem::replace(&mut self.deepest, self.unrolled);
        let typed = self.stmts(&body.stmts);
        let deepest = std::mem::replace(&mut self.deepest, outer_deepest);
        self.in_loop = false;
        self.counters.truncate(outer_counters);
        let typed = typed?;
        // The body may not run at all, so a variable that is only set in it
        // isn't set after the loop.
        self.leave_loop(&before);
        Ok((typed, deepest))
    }

    // Checks `for ($key, ..., $value) in @map { ... }`.
    pub(super) fn map_loop(
        &mut self,
        vars: &[(String, Span)],
        name: &Option<String>,
        map_span: Span,
        body: &ast::Block,
        span: Span,
    ) -> Result<TypedStmt, Diagnostic> {
        let userspace = self.context.in_userspace();
        if !userspace && !self.target.has_for_each_map_elem() {
            return Err(unsupported(
                span,
                "a loop through a map in a probe needs Linux 5.13 or later",
            )
            .with_note("BEGIN, END and interval blocks can loop through maps on any kernel"));
        }
        if self.in_loop {
            return Err(unsupported(
                span,
                "a loop through a map can't be inside another loop whose bounds aren't constants",
            ));
        }
        let known = self.maps.iter().position(|m| &m.name == name);
        // In a probe, the size of the variables depends on the types of the
        // map. Code further down can still make those wider, or even be the
        // first to set them. In userspace blocks, which are checked last, the
        // types are final.
        let found = if userspace {
            known.map(|index| self.maps[index].clone())
        } else {
            self.deferred = true;
            self.later_map(name)
                .or(known.map(|index| &self.maps[index]))
                .cloned()
        };
        let Some(info) = found else {
            let error = self.unknown_map(name, map_span);
            if userspace {
                return Err(error);
            }
            self.defer(error);
            return Ok(TypedStmt::Pass {
                body: Vec::new(),
                span,
            });
        };
        let index = known.unwrap_or_else(|| {
            self.maps.push(info.clone());
            self.maps.len() - 1
        });
        if info.key.is_empty() {
            return Err(unsupported(
                map_span,
                format!(
                    "`{0}` has no key, so it holds one value: use `{0}` itself",
                    info.display_name()
                ),
            ));
        }
        if vars.len() != info.key.len() + 1 {
            let (first, last) = (vars[0].1, vars[vars.len() - 1].1);
            return Err(Diagnostic::new(
                Code::WrongArgCount,
                first.to(last),
                format!(
                    "`{}`'s key is {}, so this needs {} variables: one for each part of the key, then one for the value",
                    info.display_name(),
                    describe_key(&info.key),
                    info.key.len() + 1
                ),
            ));
        }
        let stats = match info.value {
            MapValue::Stats { signed } if userspace => Some(signed),
            _ => None,
        };
        let value = match stats {
            Some(signed) => Type::tuple(&Stat::ALL.map(|stat| stat.ty(signed))),
            None => self.readable_value(info.value, name, map_span)?,
        };
        let mut ids = Vec::new();
        let mut counters: Vec<(String, LoopCounter)> = Vec::new();
        for ((var, at), &ty) in vars.iter().zip(info.key.iter().chain([&value])) {
            self.loop_var_is_new(var, *at, "this one")?;
            if !userspace
                && matches!(
                    ty,
                    Type::UserSymbol | Type::Joined | Type::Bytes { .. } | Type::Prefix { .. }
                )
            {
                return Err(unsupported(
                    map_span,
                    format!(
                        "`{}`'s key holds {}, which a probe can't keep in a variable",
                        info.display_name(),
                        ty.describe()
                    ),
                )
                .with_note("BEGIN, END and interval blocks can loop through this map"));
            }
            if counters.iter().any(|(name, _)| name == var) {
                return Err(Diagnostic::new(
                    Code::DuplicateName,
                    *at,
                    format!("this loop already has a `${}`", shown_var(var)),
                ));
            }
            // Each loop has its own variables, because the types of the maps
            // differ.
            let id = self.hidden_var(&format!("for {var} at {}", at.start), ty, *at);
            ids.push(id);
            counters.push((var.clone(), LoopCounter::Var(id, ty)));
        }
        if let Some(signed) = stats
            && let Some((_, counter)) = counters.last_mut()
            && let LoopCounter::Var(id, _) = *counter
        {
            *counter = LoopCounter::Stats(id, signed);
        }
        self.check_var_bytes(span)?;
        let (body, _) = self.loop_body(counters, body)?;
        let value = ids.pop().expect("a variable for the value");
        let map = MapId(index);
        self.keep_loops_map(&body, map, &ids)?;
        Ok(TypedStmt::MapLoop {
            map,
            keys: ids,
            value,
            body,
            span,
        })
    }

    // Returns an error if a loop through `map` changes the map. An entry that
    // is added during the loop may or may not be visited, and one that is
    // deleted may already have been visited. The only change allowed is to
    // delete the current entry, whose key is in the variables `keys`.
    fn keep_loops_map(
        &self,
        body: &[TypedStmt],
        map: MapId,
        keys: &[usize],
    ) -> Result<(), Diagnostic> {
        for stmt in all_stmts(body) {
            let at_hand = |deleted: &[TypedExpr]| {
                let vars = keys.iter().map(|&k| TypedExprKind::Var(k));
                deleted.iter().map(|k| k.kind.clone()).eq(vars)
            };
            let (span, does) = match stmt {
                TypedStmt::Update { map: m, span, .. } if *m == map => (span, "assign to"),
                TypedStmt::Delete { map: m, keys, span } if *m == map && !at_hand(keys) => {
                    (span, "delete other entries of")
                }
                _ => continue,
            };
            return Err(unsupported(
                *span,
                format!(
                    "a loop through `{}` can't {does} it",
                    self.maps[map.0].display_name()
                ),
            )
            .with_note("it can delete the entry it is at, by the loop's own variables"));
        }
        Ok(())
    }

    // Checks a loop with constant bounds, and generates its body once for each
    // pass.
    fn unroll(
        &mut self,
        var: &str,
        first: i64,
        last: i64,
        body: &ast::Block,
        span: Span,
    ) -> Result<Vec<TypedStmt>, Diagnostic> {
        let passes = u64::try_from(last.saturating_sub(first)).unwrap_or(0);
        let outer = self.unrolled;
        self.unrolled = outer.saturating_mul(passes).max(outer);
        self.deepest = self.deepest.max(self.unrolled);
        let before = self.var_states();
        let mut typed = Vec::new();
        let mut result = Ok(());
        for value in first..last.max(first) {
            self.counters
                .push((var.to_string(), LoopCounter::Constant(value as u64)));
            let before_pass = self.var_states();
            let pass = self.stmts(&body.stmts);
            self.counters.pop();
            match pass {
                // A `continue` jumps to the end of its pass. The pass
                // therefore needs a statement of its own, and variables set in
                // it may not be set after it.
                Ok(pass) if continues(&pass) => {
                    self.leave_loop(&before_pass);
                    typed.push(TypedStmt::Pass { body: pass, span });
                }
                Ok(pass) => typed.extend(pass),
                Err(err) => {
                    result = Err(err);
                    break;
                }
            }
            // If a pass always stops the loop, the passes after it can't be
            // reached.
            if typed.iter().any(always_stops) {
                break;
            }
        }
        self.unrolled = outer;
        result?;
        if !breaks_out(&typed) {
            return Ok(typed);
        }
        // A `break` can skip any part of the loop, so variables that are only
        // set in the loop aren't set after it.
        self.leave_loop(&before);
        Ok(vec![TypedStmt::Loop {
            counter: None,
            body: typed,
            span,
        }])
    }
}
