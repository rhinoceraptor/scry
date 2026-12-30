//! The script's maps: their declarations, the types of their keys and values, and
//! reading them.

use super::*;

/// A map's name as written in a script: `@`, `@name` or `self->name`.
pub fn map_name(name: &Option<String>) -> String {
    if ast::is_thread_map(name) {
        return name.clone().unwrap_or_default();
    }
    format!("@{}", name.as_deref().unwrap_or(""))
}

// Combines the key types of two uses of a map or pair. An integer is signed if
// either use is, and a string has the longer length. Shorter strings are
// padded with zeros in the key, so they still match the same text. Returns
// `None` if the types don't match.
pub(super) fn unify_key(a: &[Type], b: &[Type]) -> Option<Vec<Type>> {
    if a.len() != b.len() {
        return None;
    }
    a.iter()
        .zip(b)
        .map(|(a, b)| match (a, b) {
            (Type::Str { len: x }, Type::Str { len: y }) => Some(Type::Str { len: *x.max(y) }),
            _ => a.unify(*b),
        })
        .collect()
}

pub(super) fn describe_key(key: &[Type]) -> String {
    match key {
        [] => "empty".to_string(),
        [one] => one.describe(),
        many => {
            let parts: Vec<_> = many.iter().map(|t| t.describe()).collect();
            format!("({})", parts.join(", "))
        }
    }
}

impl Checker<'_> {
    // Returns the map called `name`, if the last pass found it.
    pub(super) fn later_map(&self, name: &Option<String>) -> Option<&MapInfo> {
        self.later?.iter().find(|m| &m.name == name)
    }

    // Checks `@map[keys]` in an expression. This is the last value assigned
    // for the key, or 0 if there is none.
    pub(super) fn read_map(
        &mut self,
        name: &Option<String>,
        keys: &[ast::Expr],
        span: Span,
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        let Some(existing) = self.maps.iter().find(|m| &m.name == name) else {
            return Err(self.unknown_map(name, span));
        };
        let value = existing.value;
        let ty = self.readable_value(value, name, span)?;
        let keys = self.read_keys(keys)?;
        let map = self.map(name, &keys, value, span, span)?;
        Ok((TypedExprKind::MapRead { map, keys }, ty))
    }

    // Checks `@map[keys].count`, or `$value.count` in a loop through a
    // `stats()` map, and the other fields. Returns `None` if `base` isn't a
    // `stats()` value.
    #[inline(never)]
    pub(super) fn stat(
        &mut self,
        base: &ast::Expr,
        field: &str,
        span: Span,
    ) -> Result<Option<(TypedExprKind, Type)>, Diagnostic> {
        match &base.kind {
            ExprKind::Var(var) => {
                let Some(&(_, LoopCounter::Stats(id, signed))) =
                    self.counters.iter().find(|(name, _)| name == var)
                else {
                    return Ok(None);
                };
                let stat = Stat::named(field, span)?;
                let tuple = TypedExpr {
                    kind: TypedExprKind::Var(id),
                    ty: self.vars[id].ty,
                    span: base.span,
                };
                let element = TypedExprKind::Element {
                    tuple: Box::new(tuple),
                    index: stat as usize,
                };
                Ok(Some((element, stat.ty(signed))))
            }
            ExprKind::Map { name, keys } => {
                let Some(value @ MapValue::Stats { signed }) =
                    self.maps.iter().find(|m| &m.name == name).map(|m| m.value)
                else {
                    return Ok(None);
                };
                if !self.context.in_userspace() {
                    // The error explains why a probe can't read it.
                    self.readable_value(value, name, span)?;
                }
                let stat = Stat::named(field, span)?;
                let keys = self.read_keys(keys)?;
                let map = self.map(name, &keys, value, base.span, span)?;
                Ok(Some((
                    TypedExprKind::MapStat { map, keys, stat },
                    stat.ty(signed),
                )))
            }
            _ => Ok(None),
        }
    }

    pub(super) fn unknown_map(&self, name: &Option<String>, span: Span) -> Diagnostic {
        Diagnostic::new(
            Code::UnknownName,
            span,
            format!("unknown map `{}`", map_name(name)),
        )
        .with_note("a map exists once a probe above assigns to it, as in `@start[tid] = nsecs`")
    }

    // Returns the type that the values of map `name` have when this block
    // reads them, or an error if it can't read them.
    pub(super) fn readable_value(
        &self,
        value: MapValue,
        name: &Option<String>,
        span: Span,
    ) -> Result<Type, Diagnostic> {
        // Userspace merges the values of an aggregate from every CPU, like
        // `print()`. A probe can only see the value of its own CPU.
        let userspace = self.context.in_userspace();
        Ok(match value {
            MapValue::Value { signed } => Type::Int { signed },
            MapValue::Str { len } => Type::Str { len },
            MapValue::Tuple(elements) => Type::Tuple(elements),
            MapValue::Count if userspace => Type::U64,
            MapValue::Sum { signed }
            | MapValue::Min { signed }
            | MapValue::Max { signed }
            | MapValue::Avg { signed }
                if userspace =>
            {
                Type::Int { signed }
            }
            MapValue::Stats { .. } if userspace => {
                return Err(unsupported(
                    span,
                    format!(
                        "`{}` holds `stats()` values, which aren't one number; read one with `.count`, `.avg` or `.total`",
                        map_name(name)
                    ),
                ));
            }
            _ if userspace => {
                return Err(unsupported(
                    span,
                    format!(
                        "`{}` holds {} values, which aren't one number; `print()` shows them",
                        map_name(name),
                        aggregate_name(value)
                    ),
                ));
            }
            _ => {
                return Err(unsupported(
                    span,
                    format!(
                        "`{}` holds {} values, which each CPU keeps apart, so a probe can't read them",
                        map_name(name),
                        aggregate_name(value)
                    ),
                )
                .with_note("BEGIN, END and interval blocks can read them, adding up every CPU's")
                .with_note("a map that is assigned to, as in `@start[tid] = nsecs`, can be read anywhere"));
            }
        })
    }

    // Checks the keys of a map read or `has_key()`. In userspace they must be
    // integers or strings, because the runtime can't create any other keys.
    pub(super) fn read_keys(&mut self, keys: &[ast::Expr]) -> Result<Vec<TypedExpr>, Diagnostic> {
        let userspace = self.context.in_userspace();
        let typed = keys
            .iter()
            .map(|key| self.expr(key))
            .collect::<Result<Vec<_>, _>>()?;
        if userspace
            && let Some(key) = typed
                .iter()
                .find(|k| !matches!(k.ty, Type::Int { .. } | Type::Str { .. }))
        {
            return Err(unsupported(
                key.span,
                format!(
                    "BEGIN, END and interval blocks can only look up integers and strings, but this is {}",
                    key.ty.describe()
                ),
            ));
        }
        Ok(typed)
    }

    // Checks `has_key(@map[keys])` in a probe.
    pub(super) fn has_key(
        &mut self,
        args: &[ast::Expr],
        span: Span,
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        if let [arg] = args
            && open_start_of(arg, &self.pairs).is_some()
        {
            return self.open_start(arg, None, span);
        }
        let [
            ast::Expr {
                kind: ExprKind::Map { name, keys },
                ..
            },
        ] = args
        else {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                span,
                "`has_key()` takes a map and a key, as in `has_key(@start[tid])`",
            ));
        };
        let Some(existing) = self.maps.iter().find(|m| &m.name == name) else {
            return Err(Diagnostic::new(
                Code::UnknownName,
                span,
                format!("unknown map `{}`", map_name(name)),
            )
            .with_note(
                "a map exists once a probe above assigns to it, as in `@start[tid] = nsecs`",
            ));
        };
        let value = existing.value;
        if existing.key.is_empty() || keys.is_empty() {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                span,
                "`has_key()` needs a map with keys, and a key",
            ));
        }
        if value.has_buckets() {
            return Err(unsupported(
                span,
                "`has_key()` can't look in a histogram or a series yet",
            ));
        }
        let keys = self.read_keys(keys)?;
        let map = self.map(name, &keys, value, span, span)?;
        Ok((TypedExprKind::HasKey { map, keys }, Type::U64))
    }

    // Checks `len(@map)` in a userspace block.
    pub(super) fn map_len(
        &mut self,
        args: &[ast::Expr],
        span: Span,
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        let [
            ast::Expr {
                kind: ExprKind::Map { name, keys },
                ..
            },
        ] = args
        else {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                span,
                "`len()` takes a whole map, as in `len(@calls)`",
            ));
        };
        if !keys.is_empty() {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                span,
                "`len()` takes a whole map, without a key",
            ));
        }
        if !self.context.in_userspace() {
            return Err(unsupported(
                span,
                "`len()` can only be used in BEGIN, END and interval blocks",
            ));
        }
        let Some(index) = self.maps.iter().position(|m| &m.name == name) else {
            return Err(Diagnostic::new(
                Code::UnknownName,
                span,
                format!("unknown map `{}`", map_name(name)),
            ));
        };
        Ok((TypedExprKind::MapLen { map: MapId(index) }, Type::U64))
    }

    // Sets the kind and size of each declared map. This runs after every use
    // of the maps has been checked.
    pub(super) fn apply_map_decls(&mut self, decls: &[ast::MapDecl]) -> Result<(), Diagnostic> {
        for decl in decls {
            let name = map_name(&decl.name);
            let refuse = |code, message: String| Diagnostic::new(code, decl.span, message);
            let Some(map) = self.maps.iter_mut().find(|m| m.name == decl.name) else {
                self.warnings.push(Diagnostic::warning(
                    Code::UnusedMap,
                    decl.span,
                    format!("`{name}` is declared but never used, so it isn't made"),
                ));
                continue;
            };
            let used = format!(
                "it is first used on {}",
                self.source.place(map.span, decl.span)
            );
            if map.key.is_empty() {
                return Err(refuse(
                    Code::Unsupported,
                    format!("`{name}` has no key, so it holds one value and can't be sized"),
                )
                .with_note(used));
            }
            let per_cpu = !map.value.is_assigned();
            if decl.kind.is_per_cpu() != per_cpu {
                return Err(refuse(
                    Code::MapValueMismatch,
                    if per_cpu {
                        format!(
                            "`{name}` holds {}, which each CPU keeps apart, so it can't be a `{}`",
                            map.value.name(),
                            decl.kind.name()
                        )
                    } else {
                        format!(
                            "`{name}` holds assigned values, which all CPUs share, so it can't be a `{}`",
                            decl.kind.name()
                        )
                    },
                )
                .with_note(format!(
                    "declare it with `{}({})`",
                    decl.kind.with_per_cpu(per_cpu).name(),
                    decl.entries
                ))
                .with_note(used));
            }
            // The frames of stacks are stored in a separate map. Nothing
            // removes them from it when keys are evicted, so it would fill up.
            if decl.kind.is_lru() && map.key.iter().any(|t| matches!(t, Type::Stack { .. })) {
                return Err(refuse(
                    Code::Unsupported,
                    format!("`{name}` has a stack in its key, so it can't evict entries"),
                )
                .with_note(format!(
                    "declare it with `{}({})`",
                    if per_cpu { "percpuhash" } else { "hash" },
                    decl.entries
                )));
            }
            map.declared = Some((decl.kind, decl.entries));
        }
        Ok(())
    }

    // Finds the map called `name`, or adds it. The first use of a map decides
    // the types of its key, and every later use must match them. There are two
    // exceptions: an integer becomes signed if any use of it is signed, and a
    // string becomes as long as its longest use.
    pub(super) fn map(
        &mut self,
        name: &Option<String>,
        keys: &[TypedExpr],
        value: MapValue,
        span: Span,
        value_span: Span,
    ) -> Result<MapId, Diagnostic> {
        if let Some(refused) = keys
            .iter()
            .find(|k| matches!(k.ty, Type::Joined | Type::Tuple(_)))
        {
            self.refuse_stack(refused)?;
        }
        // The time is different for each event. A formatted time in a key
        // would therefore create an entry for every event, many of which would
        // look the same.
        if let Some(time) = keys
            .iter()
            .find(|k| matches!(k.ty, Type::Formatted(Formatted::Time { .. })))
        {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                time.span,
                "`strftime()` can't be a map key, since every event's time differs; it is for `printf`",
            )
            .with_note("to count by second, key by `nsecs / 1000000000`"));
        }
        let key: Vec<Type> = keys.iter().map(|k| k.ty).collect();
        if let Some(index) = self.maps.iter().position(|m| &m.name == name) {
            let existing = &self.maps[index];
            let Some(unified) = unify_key(&existing.key, &key) else {
                let place = self.source.place(existing.span, span);
                return Err(Diagnostic::new(
                    Code::MapKeyMismatch,
                    span,
                    format!(
                        "`{}` is used with a different key than before",
                        existing.display_name()
                    ),
                )
                .with_note(format!(
                    "here the key is {}, but on {place} it is {}",
                    describe_key(&key),
                    describe_key(&existing.key),
                )));
            };
            let Some(unified_value) = existing.value.unify(value) else {
                let place = self.source.place(existing.span, value_span);
                return Err(Diagnostic::new(
                    Code::MapValueMismatch,
                    value_span,
                    format!(
                        "`{}` holds {} values, so it can't take {} here",
                        existing.display_name(),
                        aggregate_name(existing.value),
                        aggregate_name(value),
                    ),
                )
                .with_note(format!("its values were set by {place}")));
            };
            self.maps[index].key = unified;
            self.maps[index].value = unified_value;
            return Ok(MapId(index));
        }
        self.maps.push(MapInfo {
            name: name.clone(),
            key,
            value,
            span,
            deleted: false,
            declared: None,
        });
        Ok(MapId(self.maps.len() - 1))
    }
}
