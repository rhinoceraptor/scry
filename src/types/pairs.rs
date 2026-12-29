//! Pairs: two probes matched by a key. Each pair becomes a block for its
//! start probe and one for its end probe, which runs its handlers.

use super::*;

// Whether `keys` say which probe fired, with `func` or `probe`.
pub(super) fn names_probe(keys: &[TypedExpr]) -> bool {
    let stmt = TypedStmt::PairStart {
        pair: 0,
        keys: keys.to_vec(),
        captures: Vec::new(),
        span: Span::new(0, 0),
    };
    let mut found = false;
    visit_exprs(std::slice::from_ref(&stmt), None, &mut |e| {
        found |= matches!(
            e.kind,
            TypedExprKind::Builtin(Builtin::Func | Builtin::Probe)
        );
    });
    found
}

// Refuses a pair that starts and ends at the same probe, and warns about
// one whose sides both have several probes but whose key doesn't say
// which fired.
pub(super) fn check_pair_probes(
    index: usize,
    pair: &ast::Pair,
    blocks: &[TypedBlock],
    keyed_by_probe: bool,
    warnings: &mut Vec<Diagnostic>,
) -> Result<(Vec<String>, Vec<String>), Diagnostic> {
    let side = |start: bool| -> Vec<String> {
        let mut names: Vec<String> = blocks
            .iter()
            .filter(|b| match b.stmts.first() {
                Some(TypedStmt::PairStart { pair, .. }) => start && *pair == index,
                Some(TypedStmt::PairEnd { pair, .. }) => !start && *pair == index,
                _ => false,
            })
            .flat_map(|b| b.attach.iter().map(AttachPoint::name))
            .collect();
        names.sort();
        names.dedup();
        names
    };
    let (starts, ends) = (side(true), side(false));
    if let Some(both) = starts.iter().find(|s| ends.contains(s)) {
        return Err(Diagnostic::new(
            Code::InvalidPair,
            pair.span,
            format!("pair `{}` starts and ends at `{both}`", pair.name),
        )
        .with_note("the kernel doesn't order two programs on one probe, so its end could run before its start"));
    }
    if starts.len() > 1 && ends.len() > 1 && !keyed_by_probe {
        warnings.push(
            Diagnostic::warning(
                Code::AmbiguousPair,
                pair.span,
                format!(
                    "pair `{}` has {} start probes and {} end probes, so a start at one can end at another",
                    pair.name,
                    starts.len(),
                    ends.len()
                ),
            )
            .with_note("add `func` to the key to match each function's start with its own return, as in `[tid, func]`"),
        );
    }
    Ok((starts, ends))
}

/// The most pairs a script can have.
pub const MAX_PAIRS: usize = 16;
/// The most starts a nested pair keeps open for one key.
pub const MAX_NESTING: u32 = 8;
/// The most values a pair can keep.
pub const MAX_CAPTURES: usize = 8;

// The script's blocks in source order, with each pair's `NAME:end`
// handlers taken out and two blocks made for each pair: one for its start
// probe, where it is declared, and one for its end probe, which runs the
// handlers, where the last of them is.
pub(super) fn pair_blocks(
    script: &ast::Script,
    later_probes: &[&str],
) -> Result<Vec<ast::ProbeBlock>, Diagnostic> {
    if let Some(pair) = script.pairs.get(MAX_PAIRS) {
        return Err(Diagnostic::new(
            Code::InvalidPair,
            pair.span,
            format!("a script can have at most {MAX_PAIRS} pairs"),
        ));
    }
    for pair in &script.pairs {
        let invalid = |message: String| Diagnostic::new(Code::InvalidPair, pair.span, message);
        match (&pair.keys, &pair.start.keys, &pair.end.keys) {
            (Some(_), None, None) | (None, Some(_), Some(_)) => {}
            (None, None, None) => {
                return Err(invalid(format!(
                    "pair `{}` needs a key to match its probes by",
                    pair.name
                ))
                .with_note(format!("such as `pair {}[tid] = ...`", pair.name)));
            }
            (Some(_), _, _) => {
                return Err(invalid(
                    "a pair's key goes either after its name or after each probe, not both"
                        .to_string(),
                ));
            }
            _ => {
                return Err(invalid(
                    "when the probes have their own keys, both need one".to_string(),
                ));
            }
        }
        if pair.captures.len() > MAX_CAPTURES {
            return Err(invalid(format!(
                "a pair can keep at most {MAX_CAPTURES} values"
            )));
        }
        for (i, (name, _)) in pair.captures.iter().enumerate() {
            if name == "ns" || pair.captures[..i].iter().any(|(n, _)| n == name) {
                return Err(invalid(format!(
                    "pair `{}` can't keep two values called `{name}`",
                    pair.name
                ))
                .with_note("`ns` is the time between the probes"));
            }
        }
    }
    let pair_of = |block: &ast::ProbeBlock| {
        let parts = &block.probes[0].parts;
        script.pairs.iter().position(|p| p.name == parts[0])
    };
    let mut handlers: Vec<Vec<ast::ProbeBlock>> = vec![Vec::new(); script.pairs.len()];
    // Each block, with where it goes: its own place, or a pair's.
    let mut placed: Vec<(u32, ast::ProbeBlock)> = Vec::new();
    for block in &script.probes {
        let Some(pair) = pair_of(block) else {
            let probe = &block.probes[0];
            if let [name, end] = probe.parts.as_slice()
                && end == "end"
                && !PROBE_KINDS.contains(&name.as_str())
                && !later_probes.contains(&name.as_str())
            {
                let mut error = Diagnostic::new(
                    Code::UnknownName,
                    probe.span,
                    format!("there is no pair called `{name}`"),
                );
                let names: Vec<String> = script
                    .pairs
                    .iter()
                    .map(|p| format!("`{}`", p.name))
                    .collect();
                error = error.with_note(if names.is_empty() {
                    format!("declare it first, as in `pair {name}[tid] = START -> END`")
                } else {
                    format!("the pairs are {}", names.join(", "))
                });
                return Err(error);
            }
            placed.push((block.span.start, block.clone()));
            continue;
        };
        let probe = &block.probes[0];
        if probe.parts.len() != 2 || probe.parts[1] != "end" {
            return Err(Diagnostic::new(
                Code::InvalidProbe,
                probe.span,
                format!(
                    "`{}` is a pair, so its probe is `{}:end`",
                    probe.parts[0], probe.parts[0]
                ),
            ));
        }
        if let Some(other) = block.probes.get(1) {
            return Err(Diagnostic::new(
                Code::InvalidProbe,
                other.span,
                format!(
                    "`{}` must be the only probe in its block",
                    probe.parts.join(":")
                ),
            ));
        }
        handlers[pair].push(block.clone());
    }
    for (index, (pair, handlers)) in script.pairs.iter().zip(handlers).enumerate() {
        let make = |side: &ast::PairSide, kind: StmtKind| ast::ProbeBlock {
            probes: side.probes.clone(),
            predicate: side.predicate.clone(),
            body: ast::Block {
                stmts: vec![ast::Stmt {
                    kind,
                    span: pair.span,
                }],
                span: pair.span,
            },
            span: pair.span,
        };
        placed.push((
            pair.span.start,
            make(&pair.start, StmtKind::PairStart { pair: index }),
        ));
        let at = handlers.last().map_or(pair.span.start, |h| h.span.start);
        placed.push((
            at,
            make(
                &pair.end,
                StmtKind::PairEnd {
                    pair: index,
                    handlers,
                },
            ),
        ));
    }
    // Stable, so a pair's start comes before its end.
    placed.sort_by_key(|(at, _)| *at);
    Ok(placed.into_iter().map(|(_, block)| block).collect())
}

// Unifies a pair's key types: integers as map keys do, and strings to the
// longer one, since each side's string is zero-padded to it.
pub(super) struct PairState {
    pub(super) decl: ast::Pair,
    // The key's types, once a side has been checked.
    pub(super) key: Option<Vec<Type>>,
    // The kept values' types, once the start has been checked.
    pub(super) captures: Vec<Type>,
    // The kernel type of each kept value that is a pointer with one, so
    // handlers can follow it, as in `read.file->f_pos`.
    pub(super) capture_btf: Vec<Option<crate::btf::TypeId>>,
}

impl Checker<'_> {
    // A pair's key at one of its probes, checked against the other side's.
    pub(super) fn pair_key(
        &mut self,
        pair: usize,
        start: bool,
    ) -> Result<Vec<TypedExpr>, Diagnostic> {
        let decl = &self.pairs[pair].decl;
        let side = if start { &decl.start } else { &decl.end };
        let exprs = side
            .keys
            .clone()
            .or_else(|| decl.keys.clone())
            .expect("pair_blocks checks keys");
        let (name, span) = (decl.name.clone(), decl.span);
        let keys = exprs
            .iter()
            .map(|e| {
                let typed = self.expr(e)?;
                self.refuse_stack(&typed)?;
                Ok(typed)
            })
            .collect::<Result<Vec<_>, Diagnostic>>()?;
        let types: Vec<Type> = keys.iter().map(|k| k.ty).collect();
        let unified = match &self.pairs[pair].key {
            None => Some(types.clone()),
            Some(existing) => unify_key(existing, &types),
        };
        let Some(unified) = unified else {
            return Err(Diagnostic::new(
                Code::MapKeyMismatch,
                span,
                format!(
                    "pair `{name}`'s key is {} at one probe but {} at the other",
                    describe_key(self.pairs[pair].key.as_deref().unwrap_or_default()),
                    describe_key(&types)
                ),
            ));
        };
        self.pairs[pair].key = Some(unified);
        Ok(keys)
    }

    pub(super) fn pair_start(&mut self, pair: usize, span: Span) -> Result<TypedStmt, Diagnostic> {
        let keys = self.pair_key(pair, true)?;
        let decl = self.pairs[pair].decl.clone();
        let mut captures = Vec::new();
        let mut capture_btf = Vec::new();
        for (name, expr) in &decl.captures {
            capture_btf.push(self.pointer_type(expr)?);
            let value = self.expr(expr)?;
            if !matches!(
                value.ty,
                Type::Stack { .. } | Type::Str { .. } | Type::Int { .. }
            ) {
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    expr.span,
                    format!(
                        "`{name}` can't keep {}; pairs keep integers, strings and stacks",
                        value.ty.describe()
                    ),
                ));
            }
            captures.push(value);
        }
        self.pairs[pair].captures = captures.iter().map(|c| c.ty).collect();
        self.pairs[pair].capture_btf = capture_btf;
        Ok(TypedStmt::PairStart {
            pair,
            keys,
            captures,
            span,
        })
    }

    pub(super) fn pair_end(
        &mut self,
        pair: usize,
        handlers: &[ast::ProbeBlock],
        span: Span,
    ) -> Result<TypedStmt, Diagnostic> {
        let keys = self.pair_key(pair, false)?;
        let decl = self.pairs[pair].decl.clone();
        // The duration and kept values are variables the handlers read as
        // `NAME.ns` and `NAME.field`; `$` names can't hold a `.`.
        let mut vars = Vec::new();
        let types = std::iter::once(Type::U64).chain(self.pairs[pair].captures.clone());
        let names = std::iter::once("ns").chain(decl.captures.iter().map(|(n, _)| n.as_str()));
        for (name, ty) in names.zip(types) {
            let size = ty.size();
            self.vars.push(VarInfo {
                set: true,
                name: format!("{}.{name}", decl.name),
                ty,
                widest: ty,
                size,
                span,
            });
            vars.push(self.vars.len() - 1);
        }
        self.current_pair = Some(pair);
        let mut typed = Vec::new();
        // An earlier handler that always calls `exit()` ends the program.
        let mut exited = false;
        for handler in handlers {
            if exited {
                self.warnings.push(Diagnostic::warning(
                    Code::UnreachableCode,
                    handler.span,
                    format!(
                        "this never runs, because an earlier `{}:end` block always calls `exit()`",
                        decl.name
                    ),
                ));
            }
            let first_var = self.vars.len();
            let predicate = match &handler.predicate {
                Some(expr) => Some(self.int_expr(expr, "a predicate")?),
                None => None,
            };
            let stmts = self.stmts(&handler.body.stmts)?;
            // Each handler's variables are its own, as each block's are.
            for var in &mut self.vars[first_var..] {
                var.name.insert(0, '\0');
            }
            exited |= predicate.is_none() && stmts.iter().any(always_exits);
            typed.push(Handler {
                predicate,
                stmts,
                span: handler.span,
            });
        }
        self.current_pair = None;
        Ok(TypedStmt::PairEnd {
            pair,
            keys,
            vars,
            handlers: typed,
            span,
        })
    }

    // The kernel type of `expr` if it is a pointer with one.
    pub(super) fn pointer_type(
        &mut self,
        expr: &ast::Expr,
    ) -> Result<Option<crate::btf::TypeId>, Diagnostic> {
        let Some(place) = self.kernel_place(expr)? else {
            return Ok(None);
        };
        let btf = self.btf(expr.span)?;
        let is_pointer = matches!(
            btf.kind(btf.resolve(place.ty)),
            crate::btf::Kind::Ptr { .. }
        );
        // Kept as a number, since the handler would take it for the
        // kernel's: `uptr()` there says what it is.
        if place.user {
            return Ok(None);
        }
        // A module's own type means nothing in the end's block, which may
        // use another module's types: such a pointer is kept as a number.
        let module_type = btf
            .base()
            .is_some_and(|base| place.ty as usize >= base.len());
        Ok((is_pointer && !module_type).then_some(place.ty))
    }

    // A kept pointer read in its pair's handler, as a place to follow:
    // the `read.file` of `read.file->f_pos`.
    pub(super) fn kept_pointer(
        &self,
        base: &ast::Expr,
        field: &str,
        span: Span,
    ) -> Option<KernelPlace> {
        let ExprKind::Ident(name) = &base.kind else {
            return None;
        };
        let pair = self.current_pair?;
        let state = &self.pairs[pair];
        if &state.decl.name != name {
            return None;
        }
        let index = state.decl.captures.iter().position(|(n, _)| n == field)?;
        let ty = state.capture_btf.get(index).copied().flatten()?;
        let full = format!("{name}.{field}");
        let var = self.vars.iter().position(|v| v.name == full)?;
        Some(KernelPlace {
            place: Location::Value(TypedExpr {
                kind: TypedExprKind::Var(var),
                ty: Type::U64,
                span,
            }),
            ty,
            user: false,
        })
    }

    // `NAME[keys].field` or `NAME[keys].ns`, with `field`, or
    // `has_key(NAME[keys])` without: the latest open start for the key, in
    // a probe. `start` is `NAME[keys]`.
    pub(super) fn open_start(
        &mut self,
        start: &ast::Expr,
        field: Option<&str>,
        span: Span,
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        let (pair, keys) = open_start_of(start, &self.pairs).expect("the caller checked");
        let name = self.pairs[pair].decl.name.clone();
        if self.context.in_userspace() {
            return Err(unsupported(
                span,
                format!(
                    "a pair's open starts can only be read in probes; `print(open({name}))` lists them"
                ),
            ));
        }
        let Some(key) = self.pairs[pair].key.clone() else {
            return Err(unsupported(
                span,
                format!("pair `{name}` is read above its probes; declare it first"),
            ));
        };
        let typed = keys
            .iter()
            .map(|key| self.expr(key))
            .collect::<Result<Vec<_>, _>>()?;
        let fits = typed.len() == key.len()
            && typed.iter().zip(&key).all(|(t, k)| {
                matches!(
                    (t.ty, k),
                    (Type::Int { .. }, Type::Int { .. }) | (Type::Str { .. }, Type::Str { .. })
                )
            });
        if !fits {
            let given: Vec<Type> = typed.iter().map(|t| t.ty).collect();
            return Err(Diagnostic::new(
                Code::MapKeyMismatch,
                start.span,
                format!("pair `{name}` has a different key"),
            )
            .with_note(format!(
                "here the key is {}, but the pair's is {}",
                describe_key(&given),
                describe_key(&key)
            )));
        }
        let (part, ty) = match field {
            None => (StartPart::Open, Type::U64),
            Some("ns") => (StartPart::Ns, Type::U64),
            Some(field) => {
                let captures = &self.pairs[pair].decl.captures;
                let Some(index) = captures.iter().position(|(n, _)| n == field) else {
                    let mut fields = vec!["ns".to_string()];
                    fields.extend(captures.iter().map(|(n, _)| n.clone()));
                    return Err(Diagnostic::new(
                        Code::UnknownName,
                        span,
                        format!("pair `{name}` has no `{field}`"),
                    )
                    .with_note(format!("it has {}", fields.join(", "))));
                };
                // A kept pointer is a plain number here: following it would
                // need the start's kernel types.
                (StartPart::Kept(index), self.pairs[pair].captures[index])
            }
        };
        Ok((
            TypedExprKind::OpenStart {
                pair,
                keys: typed,
                part,
            },
            ty,
        ))
    }

    // `NAME.ns` or `NAME.field` in a `NAME:end` handler, if `base` names a
    // pair.
    pub(super) fn pair_field(
        &self,
        base: &ast::Expr,
        field: &str,
        span: Span,
    ) -> Option<Result<(TypedExprKind, Type), Diagnostic>> {
        let ExprKind::Ident(name) = &base.kind else {
            return None;
        };
        let pair = self.pairs.iter().position(|p| &p.decl.name == name)?;
        if self.current_pair != Some(pair) {
            return Some(Err(Diagnostic::new(
                Code::Unsupported,
                span,
                format!("`{name}.{field}` can only be read in `{name}:end` blocks"),
            )));
        }
        let full = format!("{name}.{field}");
        Some(match self.vars.iter().position(|v| v.name == full) {
            Some(id) => Ok((TypedExprKind::Var(id), self.vars[id].ty)),
            None => {
                let mut fields = vec!["ns".to_string()];
                fields.extend(
                    self.pairs[pair]
                        .decl
                        .captures
                        .iter()
                        .map(|(n, _)| n.clone()),
                );
                Err(Diagnostic::new(
                    Code::UnknownName,
                    span,
                    format!("pair `{name}` has no `{field}`"),
                )
                .with_note(format!("it has {}", fields.join(", "))))
            }
        })
    }

    // `print(open(NAME))`: the starts of a pair with no end yet.
    pub(super) fn print_open(
        &mut self,
        args: &[ast::Expr],
        span: Span,
    ) -> Result<TypedStmt, Diagnostic> {
        let [
            ast::Expr {
                kind: ExprKind::Ident(name),
                span: name_span,
            },
        ] = args
        else {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                span,
                "`open()` takes a pair's name, as in `open(read)`",
            ));
        };
        let Some(pair) = self.pairs.iter().position(|p| &p.decl.name == name) else {
            return Err(Diagnostic::new(
                Code::UnknownName,
                *name_span,
                format!("there is no pair called `{name}`"),
            ));
        };
        Ok(TypedStmt::PrintOpen { pair, span })
    }
}

/// The pair and the keys of `expr`, if it is `NAME[keys]` for a pair.
pub(super) fn open_start_of<'e>(
    expr: &'e ast::Expr,
    pairs: &[PairState],
) -> Option<(usize, &'e [ast::Expr])> {
    let ExprKind::Index { base, index } = &expr.kind else {
        return None;
    };
    let ExprKind::Ident(name) = &base.kind else {
        return None;
    };
    let pair = pairs.iter().position(|p| &p.decl.name == name)?;
    Some((pair, index))
}
