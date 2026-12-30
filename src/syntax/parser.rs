//! A hand-written recursive descent parser, with Pratt parsing for binary
//! operators.
//!
//! The parser drives the [`Lexer`]: it asks for a probe where one can start,
//! and for an ordinary token everywhere else. It stops at the first error.

use std::collections::{HashMap, HashSet, VecDeque};

use super::ast::*;
use super::diagnostic::{Code, Diagnostic};
use super::lexer::{Lexer, Token, TokenKind};
use super::macros::{
    Args, Expansion, Macro, MacroUse, Param, TooLarge, all_exprs, children, expr_size,
    is_script_arg, measure,
};
use super::span::{Source, Span};

/// How deeply parentheses, unary operators, casts, `?:` and blocks may be
/// nested. The parser recurses for each of them, so the limit prevents input
/// like `((((...` from overflowing the stack. Real scripts stay far below it.
const MAX_NESTING: usize = 64;

/// The maximum depth of an expression's tree, where its values count as a
/// level. The parser reads a chain such as `a + b + c` in a loop, but the
/// resulting tree is as deep as the chain is long. Filters also add their own
/// depth where they are used. With this limit, every pass over the tree can
/// recurse without overflowing the stack.
const MAX_DEPTH: usize = 128;

/// How many tokens filters and macros may add in total to a script where they
/// are used. A filter can use another one twice, and a chain of these doubles
/// in size each time. Without a limit, a few lines could expand to more than
/// fits in memory.
const MAX_EXPANSION: usize = 100_000;

/// The most entries that a declared map can hold, which is the same as for
/// `--map-entries`.
pub const MAX_MAP_ENTRIES: u32 = 1 << 24;

/// Parses a whole script, including the files it imports. `source` must have
/// those files in the order in which the parser reaches them, which is the
/// order in which [`next_import`] returns them.
pub fn parse(source: &Source) -> Result<Script, Diagnostic> {
    Parser::new(source).script()
}

/// Returns the path and position of the first import whose file isn't in
/// `source` yet. Returns `None` if `source` has all of the files, or if there
/// is a syntax error before the next import.
pub fn next_import(source: &Source) -> Option<(String, Span)> {
    let mut parser = Parser::new(source);
    let _ = parser.script();
    parser.missing
}

impl<'a> Parser<'a> {
    fn new(source: &'a Source) -> Parser<'a> {
        Parser {
            source,
            lexer: Lexer::new(source),
            peeked: VecDeque::new(),
            nesting: 0,
            depth: 0,
            exprs: 0,
            tokens: 0,
            expanded: 0,
            groups: HashMap::new(),
            filters: HashMap::new(),
            names: HashMap::new(),
            macros: HashMap::new(),
            uses: Vec::new(),
            named: 0,
            in_predicate: false,
            loops: 0,
            before: None,
            last_use: None,
            declaring: None,
            ends_open: false,
            files: 1,
            missing: None,
            order: 0,
        }
    }
}

// The expression of a named filter, and how many tokens it expands to,
// including the filters that it uses.
struct Filter {
    expr: Expr,
    size: usize,
}

struct Parser<'a> {
    source: &'a Source,
    lexer: Lexer<'a>,
    // Tokens that were read ahead but not used yet. There are never more than
    // two.
    peeked: VecDeque<Token>,
    nesting: usize,
    // The depth of the tree on the path from the top of the current expression
    // to the part being read. This stops a chain from building a deep tree
    // before the whole expression is measured.
    depth: usize,
    // How many calls to `expr` are in progress.
    exprs: usize,
    // How many tokens have been read, plus how many were added by filters and
    // macros where they are used.
    tokens: usize,
    expanded: usize,
    // The probes of each group declared as `probeset NAME = ...`.
    groups: HashMap<String, Vec<Probe>>,
    // The expression of each filter declared as `filter NAME = expr`.
    filters: HashMap<String, Filter>,
    // Where each probe group, filter, macro and pair is declared. They all
    // share one namespace.
    names: HashMap<String, Span>,
    // Whether the parser is inside a predicate, where filters can be used.
    in_predicate: bool,
    // How many `for` loops the current statement is in.
    loops: usize,
    macros: HashMap<String, Macro>,
    // Every use of a macro so far, and how many variables have been given
    // names for them.
    uses: Vec<MacroUse>,
    named: usize,
    // The statements from macros used in the current statement, which must run
    // before it. This is `None` where statements can't be put first, or where
    // they would run at the wrong time.
    before: Option<Vec<Stmt>>,
    // The last use of a macro that was read.
    last_use: Option<Span>,
    // The name of the macro being declared, and how deeply nested the block of
    // its body is.
    declaring: Option<(String, usize)>,
    // Whether the last statement of the last block has no `;` after it.
    ends_open: bool,
    // How many of the source's files the parser has started to read.
    files: usize,
    // An import whose file isn't in the source.
    missing: Option<(String, Span)>,
    // How many blocks and pairs there are so far.
    order: u32,
}

// The items of a script, collected while it is read.
#[derive(Default)]
struct Items {
    probes: Vec<ProbeBlock>,
    pairs: Vec<Pair>,
    maps: Vec<MapDecl>,
}

impl Parser<'_> {
    fn script(&mut self) -> Result<Script, Diagnostic> {
        let mut items = Items::default();
        self.items(&mut items)?;
        let Items {
            probes,
            pairs,
            maps,
        } = items;
        if probes.is_empty() && pairs.is_empty() {
            let end = self.source.text().len();
            return Err(Diagnostic::new(
                Code::EmptyScript,
                Span::new(end, end),
                "the script has no probes",
            )
            .with_note("for example: tracepoint:raw_syscalls:sys_enter { @[comm] = count(); }"));
        }
        Ok(Script {
            probes,
            pairs,
            maps,
            uses: std::mem::take(&mut self.uses),
        })
    }

    // Reads the rest of a file, including the files that it imports.
    fn items(&mut self, items: &mut Items) -> Result<(), Diagnostic> {
        loop {
            let token = self.probe_token()?;
            if token.kind == TokenKind::Eof {
                return Ok(());
            }
            if token.kind == TokenKind::Probe("import".to_string()) {
                self.import(items)?;
                continue;
            }
            if token.kind == TokenKind::Probe("pair".to_string()) {
                items.pairs.push(self.pair(token.span)?);
                continue;
            }
            if token.kind == TokenKind::Probe("probeset".to_string()) {
                self.group()?;
                continue;
            }
            if token.kind == TokenKind::Probe("filter".to_string()) {
                self.filter()?;
                continue;
            }
            if token.kind == TokenKind::Probe("macro".to_string()) {
                self.macro_decl()?;
                continue;
            }
            if token.kind == TokenKind::Probe("let".to_string()) {
                let decl = self.map_decl(token.span)?;
                if let Some(earlier) = items.maps.iter().find(|m| m.name == decl.name) {
                    let name = crate::types::map_name(&decl.name);
                    return Err(Diagnostic::new(
                        Code::DuplicateName,
                        decl.span,
                        format!("`{name}` is already declared"),
                    )
                    .with_note(format!(
                        "it is declared on {}",
                        self.source.place(earlier.span, decl.span)
                    )));
                }
                items.maps.push(decl);
                continue;
            }
            items.probes.push(self.probe_block(token)?);
        }
    }

    // Parses `import "FILE";` after the `import`, by reading the items of that
    // file here. No file is imported twice, so the files in the source are in
    // the order in which the parser reaches them.
    fn import(&mut self, items: &mut Items) -> Result<(), Diagnostic> {
        let token = self.bump()?;
        let TokenKind::Str(path) = token.kind else {
            return Err(self
                .unexpected(&token, "the file to import, in quotes")
                .with_note("as in `import \"lib/disks.scry\";`"));
        };
        self.expect(TokenKind::Semi, "`;` to end the import")?;
        if self.files >= self.source.files().len() {
            self.missing = Some((path, token.span));
            return Err(Diagnostic::new(
                Code::ImportFailed,
                token.span,
                "this file wasn't sent with the script",
            ));
        }
        let file = Lexer::in_file(self.source, self.files as u16);
        self.files += 1;
        let importer = std::mem::replace(&mut self.lexer, file);
        self.items(items)?;
        self.lexer = importer;
        Ok(())
    }

    // Parses `let @NAME = KIND(ENTRIES);` after the `let`. This doesn't read
    // ahead at the end, because a probe comes next.
    fn map_decl(&mut self, start: Span) -> Result<MapDecl, Diagnostic> {
        let token = self.bump()?;
        let name = match &token.kind {
            TokenKind::Map(name) => name.clone(),
            TokenKind::Ident(name) if name == "self" => {
                return Err(Diagnostic::new(
                    Code::Unsupported,
                    token.span,
                    "`self->` variables can't be declared",
                )
                .with_note("`--map-entries` sizes them"));
            }
            _ => return Err(self.unexpected(&token, "a map such as `@name` after `let`")),
        };
        self.expect(TokenKind::Assign, "`=` and the kind of map")?;
        let token = self.bump()?;
        let kind = match &token.kind {
            TokenKind::Ident(kind) => HashKind::ALL.into_iter().find(|k| k.name() == kind),
            _ => None,
        };
        let Some(kind) = kind else {
            return Err(
                self.unexpected(&token, "`hash`, `lruhash`, `percpuhash` or `percpulruhash`")
            );
        };
        self.expect(TokenKind::LParen, "`(` and how many entries the map holds")?;
        let token = self.bump()?;
        let TokenKind::Int(entries) = token.kind else {
            return Err(self.unexpected(&token, "how many entries the map holds"));
        };
        let entries = u32::try_from(entries)
            .ok()
            .filter(|n| (1..=MAX_MAP_ENTRIES).contains(n))
            .ok_or_else(|| {
                Diagnostic::new(
                    Code::Unsupported,
                    token.span,
                    format!("a map holds from 1 to {MAX_MAP_ENTRIES} entries"),
                )
            })?;
        self.expect(TokenKind::RParen, "`)` after the number of entries")?;
        let end = self.expect(TokenKind::Semi, "`;` to end the declaration")?;
        Ok(MapDecl {
            name,
            kind,
            entries,
            span: start.to(end.span),
        })
    }

    // Parses
    // `pair NAME[KEYS] = START[KEYS] /PREDICATE/ with { NAME = expr, ... } ->
    // END[KEYS]`
    // after the `pair`. This doesn't read ahead at the end, because a probe
    // comes next.
    fn pair(&mut self, start_span: Span) -> Result<Pair, Diagnostic> {
        let token = self.bump()?;
        let TokenKind::Ident(mut name) = token.kind else {
            return Err(self.unexpected(&token, "the pair's name after `pair`"));
        };
        // `pair nested NAME` is a nested pair, but `pair nested[tid]` is a
        // pair called nested.
        let mut nested = false;
        if name == "nested" && matches!(self.peek()?.kind, TokenKind::Ident(_)) {
            let TokenKind::Ident(real) = self.bump()?.kind else {
                unreachable!("peeked an identifier")
            };
            (name, nested) = (real, true);
        }
        self.declare(&name, token.span, "pair")?;
        let keys = if self.peek()?.kind == TokenKind::LBracket {
            Some(self.bracketed_keys()?)
        } else {
            None
        };
        self.expect(TokenKind::Assign, "`=` and the pair's two probes")?;
        let mut start = self.pair_side()?;
        if self.peek()?.kind == TokenKind::Slash {
            self.bump()?;
            start.predicate = Some(self.predicate()?);
            self.expect(TokenKind::Slash, "`/` to end the predicate")?;
        }
        let mut captures = Vec::new();
        if matches!(&self.peek()?.kind, TokenKind::Ident(w) if w == "with") {
            self.bump()?;
            self.expect(TokenKind::LBrace, "`{` to start the values to keep")?;
            loop {
                if self.peek()?.kind == TokenKind::RBrace {
                    self.bump()?;
                    break;
                }
                let token = self.bump()?;
                let TokenKind::Ident(field) = token.kind else {
                    return Err(self.unexpected(&token, "a name for a value to keep, or `}`"));
                };
                self.expect(TokenKind::Assign, "`=` after the name")?;
                captures.push((field, self.expr()?));
                let token = self.bump()?;
                match token.kind {
                    TokenKind::Comma | TokenKind::Semi => {}
                    TokenKind::RBrace => break,
                    _ => return Err(self.unexpected(&token, "`,` or `}`")),
                }
            }
        }
        let arrow = self.bump()?;
        if arrow.kind != TokenKind::Arrow {
            return Err(self.unexpected(&arrow, "`->` and the probe that ends the pair"));
        }
        let (end, end_span) = self.pair_side_spanned()?;
        if self.lexer.next_is(b'/')? {
            let slash = self.bump()?;
            return Err(Diagnostic::new(
                Code::InvalidPair,
                slash.span,
                "a pair's end probe can't have a predicate",
            )
            .with_note(format!(
                "an end that didn't match would leave its start open; filter in a block instead, as in `{name}:end /PREDICATE/ {{ ... }}`"
            )));
        }
        let last = end
            .keys
            .as_ref()
            .and_then(|k| k.last())
            .map_or(end_span, |k| k.span);
        Ok(Pair {
            name,
            nested,
            keys,
            start,
            end,
            captures,
            order: self.next_order(),
            span: start_span.to(last),
        })
    }

    // Parses one side of a pair: a probe, and its own key if there is a `[`.
    // If there isn't, this reads nothing after the probe.
    fn pair_side(&mut self) -> Result<PairSide, Diagnostic> {
        Ok(self.pair_side_spanned()?.0)
    }

    // Like `pair_side`, but also returns the span of the probe or group name
    // as written.
    fn pair_side_spanned(&mut self) -> Result<(PairSide, Span), Diagnostic> {
        let token = self.probe_token()?;
        if token.kind == TokenKind::Eof {
            return Err(Diagnostic::new(
                Code::ExpectedProbe,
                token.span,
                "expected a probe for the pair",
            ));
        }
        let span = token.span;
        let probes = self.probes_of(token)?;
        let keys = if self.lexer.next_is(b'[')? {
            Some(self.bracketed_keys()?)
        } else {
            None
        };
        Ok((
            PairSide {
                probes,
                keys,
                predicate: None,
            },
            span,
        ))
    }

    // Parses `probeset NAME = PROBE, ...` after the `probeset`. Each probe can
    // also be a group that was declared earlier. This doesn't read ahead at
    // the end, because a probe comes next.
    fn group(&mut self) -> Result<(), Diagnostic> {
        let token = self.bump()?;
        let TokenKind::Ident(name) = token.kind else {
            return Err(self.unexpected(&token, "the group's name after `probeset`"));
        };
        self.declare(&name, token.span, "probe group")?;
        self.expect(TokenKind::Assign, "`=` and the group's probes")?;
        let (mut probes, mut seen) = (Vec::new(), HashSet::new());
        loop {
            let token = self.probe_token()?;
            if token.kind == TokenKind::Eof {
                return Err(Diagnostic::new(
                    Code::ExpectedProbe,
                    token.span,
                    format!("expected a probe for group `{name}`"),
                ));
            }
            add_probes(&mut probes, &mut seen, self.probes_of(token)?);
            if !self.lexer.next_is(b',')? {
                break;
            }
            self.bump()?;
        }
        if self.lexer.next_is(b'/')? || self.lexer.next_is(b'{')? {
            let token = self.bump()?;
            return Err(Diagnostic::new(
                Code::InvalidProbe,
                token.span,
                format!("a probe group is only a list of probes, so `{name}` can't have a predicate or actions here"),
            )
            .with_note(format!("use the group in a block of its own: `{name} /PREDICATE/ {{ ... }}`")));
        }
        self.groups.insert(name, probes);
        Ok(())
    }

    // Parses `filter NAME = expr` after the `filter`, with an optional `;`.
    // This doesn't read ahead at the end, because a probe comes next.
    fn filter(&mut self) -> Result<(), Diagnostic> {
        let token = self.bump()?;
        let TokenKind::Ident(name) = token.kind else {
            return Err(self.unexpected(&token, "the filter's name after `filter`"));
        };
        self.declare(&name, token.span, "filter")?;
        self.expect(TokenKind::Assign, "`=` and the filter's condition")?;
        let (tokens, expanded) = (self.tokens, self.expanded);
        let expr = self.predicate()?;
        let filter = Filter {
            expr,
            size: (self.tokens - tokens) + (self.expanded - expanded),
        };
        if self.peek()?.kind == TokenKind::Semi {
            self.bump()?;
        }
        // To find the end of the expression, the parser had to read the next
        // token. Read it again as a probe.
        if let Some(next) = self.peeked.pop_front() {
            debug_assert!(self.peeked.is_empty());
            self.peeked.clear();
            self.lexer.rewind(next.span.start as usize);
        }
        self.filters.insert(name, filter);
        Ok(())
    }

    // Parses `macro NAME($x, e, @m) { ... }` after the `macro`. This doesn't
    // read ahead at the end, because a probe comes next.
    fn macro_decl(&mut self) -> Result<(), Diagnostic> {
        let token = self.bump()?;
        let TokenKind::Ident(name) = token.kind else {
            return Err(self.unexpected(&token, "the macro's name after `macro`"));
        };
        if crate::types::FUNCTIONS.contains(&name.as_str()) || KEYWORDS.contains(&name.as_str()) {
            return Err(Diagnostic::new(
                Code::DuplicateName,
                token.span,
                format!("`{name}` is part of the language, so a macro can't be called that"),
            ));
        }
        self.declare(&name, token.span, "macro")?;
        self.expect(TokenKind::LParen, "`(` and the macro's parameters")?;
        let mut params: Vec<Param> = Vec::new();
        while self.peek()?.kind != TokenKind::RParen {
            let param = self.param()?;
            if params.contains(&param.0) {
                return Err(Diagnostic::new(
                    Code::DuplicateName,
                    param.1,
                    format!("`{name}` already has a parameter `{}`", param.0.shown()),
                ));
            }
            params.push(param.0);
            if self.peek()?.kind != TokenKind::Comma {
                break;
            }
            self.bump()?;
        }
        self.expect(TokenKind::RParen, "`,` or `)` after the parameter")?;
        self.declaring = Some((name.clone(), self.nesting + 1));
        let body = self.block_after("`{` to start what the macro does");
        self.declaring = None;
        let mut body = body?.stmts;
        let value = match body.pop_if(|s| self.ends_open && matches!(s.kind, StmtKind::Expr(_))) {
            Some(Stmt {
                kind: StmtKind::Expr(value),
                ..
            }) => Some(value),
            _ => None,
        };
        let (size, nesting) = measure(&body);
        let size = size + value.as_ref().map_or(0, expr_size);
        self.macros.insert(
            name,
            Macro {
                params,
                body,
                value,
                size,
                nesting,
                span: token.span,
            },
        );
        Ok(())
    }

    fn param(&mut self) -> Result<(Param, Span), Diagnostic> {
        let token = self.bump()?;
        let param = match token.kind {
            TokenKind::Var(name) if !is_script_arg(&name) => Param::Var(name),
            TokenKind::Map(Some(name)) => Param::Map(name),
            TokenKind::Ident(name) => {
                if crate::types::is_builtin_name(&name) || self.names.contains_key(&name) {
                    return Err(Diagnostic::new(
                        Code::DuplicateName,
                        token.span,
                        format!(
                            "`{name}` already means something, so a parameter can't be called that"
                        ),
                    ));
                }
                Param::Expr(name)
            }
            _ => {
                return Err(self
                    .unexpected(&token, "a parameter")
                    .with_note("`$x` takes a variable, `x` an expression and `@x` a map"));
            }
        };
        Ok((param, token.span))
    }

    // Parses `NAME(ARGS)`, which is a use of a macro, starting at its name.
    // The macro's statements are added to `before`. Returns the macro's value,
    // if it has one, and the span of the use.
    fn use_macro(&mut self) -> Result<(Option<Expr>, Span), Diagnostic> {
        let token = self.bump()?;
        let TokenKind::Ident(name) = token.kind else {
            unreachable!("checked by the caller")
        };
        self.expect(TokenKind::LParen, "`(`")?;
        let (args, close) = self.list(TokenKind::RParen, "`)` to end the arguments")?;
        let span = token.span.to(close);
        let args = self.macro_args(&name, args, span)?;
        let used = &self.macros[&name];
        if self.before.is_none() && !used.body.is_empty() {
            return Err(Diagnostic::new(
                Code::Unsupported,
                span,
                format!("macro `{name}` does more than give a value, so it can't be used here"),
            )
            .with_note(
                "it can't be in a predicate, or where it may not run: after `&&` or `||`, or in `?:`",
            ));
        }
        if self.nesting + used.nesting > MAX_NESTING {
            return Err(self.nested_too_deep(span));
        }
        self.expanded += used.size;
        let room = MAX_EXPANSION.checked_sub(self.expanded);
        let Some(room) = room else {
            return Err(expands_too_much(span));
        };
        let (mut body, mut value) = (used.body.clone(), used.value.clone());
        self.uses.push(MacroUse {
            name,
            span,
            declared: used.span,
        });
        let mut expansion = Expansion {
            args,
            number: self.uses.len() as u32,
            uses: &mut self.uses,
            inner: HashMap::new(),
            locals: HashMap::new(),
            named: &mut self.named,
            room,
        };
        expansion
            .stmts(&mut body)
            .and_then(|()| value.iter_mut().try_for_each(|v| expansion.expr(v)))
            .map_err(|TooLarge| expands_too_much(span))?;
        self.expanded = MAX_EXPANSION - expansion.room;
        if let Some(value) = &mut value {
            // The expressions around it calculate their own spans from this
            // one.
            value.span = span;
        }
        if all_exprs(&body)
            .into_iter()
            .chain(&value)
            .any(|e| tree_depth(e) > MAX_DEPTH)
        {
            return Err(self.too_deep(span));
        }
        self.before.get_or_insert_default().extend(body);
        self.last_use = Some(span);
        Ok((value, span))
    }

    // Matches the arguments of a use of macro `name` with its parameters.
    fn macro_args(&self, name: &str, args: Vec<Expr>, span: Span) -> Result<Args, Diagnostic> {
        let params = &self.macros[name].params;
        if args.len() != params.len() {
            let shown: Vec<String> = params.iter().map(Param::shown).collect();
            return Err(Diagnostic::new(
                Code::WrongArgCount,
                span,
                format!(
                    "`{name}({})` takes {} argument{}, not {}",
                    shown.join(", "),
                    params.len(),
                    if params.len() == 1 { "" } else { "s" },
                    args.len()
                ),
            ));
        }
        let mut matched = Args::default();
        for (param, arg) in params.iter().zip(args) {
            match (param, arg.kind) {
                (Param::Var(param), ExprKind::Var(var)) => {
                    matched.vars.insert(param.clone(), var);
                }
                (Param::Map(param), ExprKind::Map { name, keys }) if keys.is_empty() => {
                    matched.maps.insert(param.clone(), name);
                }
                (Param::Expr(param), kind) => {
                    let arg = Expr {
                        kind,
                        span: arg.span,
                    };
                    let size = expr_size(&arg);
                    matched.exprs.insert(param.clone(), (arg, size));
                }
                (param, _) => {
                    return Err(Diagnostic::new(
                        Code::TypeMismatch,
                        arg.span,
                        format!("`{name}`'s `{}` takes {}", param.shown(), param.wants()),
                    ));
                }
            }
        }
        Ok(matched)
    }

    // Returns the macro that is used next, if the next tokens are the use of a
    // macro.
    fn next_macro(&mut self) -> Result<Option<&Macro>, Diagnostic> {
        self.fill(1)?;
        let is_name = matches!(self.peeked[0].kind, TokenKind::Ident(_));
        if self.macros.is_empty() || !is_name || self.peek2()?.kind != TokenKind::LParen {
            return Ok(None);
        }
        Ok(match &self.peeked[0].kind {
            TokenKind::Ident(name) => self.macros.get(name),
            _ => None,
        })
    }

    // Runs `read` on something that may not run at all, or may run more than
    // once. Macros in it may only have a value, because their statements can't
    // be put before the current statement.
    fn values_only<T>(
        &mut self,
        read: impl FnOnce(&mut Self) -> Result<T, Diagnostic>,
    ) -> Result<T, Diagnostic> {
        let outer = self.before.take();
        let result = read(self);
        self.before = outer;
        result
    }

    // Reads a statement and adds it to `stmts`, after the statements of any
    // macros in it. Returns whether there was a statement besides those: if a
    // macro is used on its own, there may be nothing else.
    fn stmt_into(
        &mut self,
        stmts: &mut Vec<Stmt>,
        read: fn(&mut Self) -> Result<Option<Stmt>, Diagnostic>,
    ) -> Result<bool, Diagnostic> {
        let outer = self.before.replace(Vec::new());
        let stmt = read(self);
        let before = std::mem::replace(&mut self.before, outer);
        stmts.extend(before.into_iter().flatten());
        let stmt = stmt?;
        let left = stmt.is_some();
        stmts.extend(stmt);
        Ok(left)
    }

    // Records the name of a probe group, filter, macro or pair. The name must
    // be new, and can't be the name of a builtin.
    fn declare(&mut self, name: &str, span: Span, what: &str) -> Result<(), Diagnostic> {
        if let Some(earlier) = self.names.get(name) {
            return Err(Diagnostic::new(
                Code::DuplicateName,
                span,
                format!("`{name}` is already the name of a probe group, filter, macro or pair"),
            )
            .with_note(format!(
                "it is declared on {}",
                self.source.place(*earlier, span)
            )));
        }
        if what != "pair" && crate::types::is_builtin_name(name) {
            return Err(Diagnostic::new(
                Code::DuplicateName,
                span,
                format!("`{name}` is a builtin, so a {what} can't be called that"),
            ));
        }
        self.names.insert(name.to_string(), span);
        Ok(())
    }

    // Returns the probes for a probe token, which is either the name of a
    // group or a single probe.
    fn probes_of(&self, token: Token) -> Result<Vec<Probe>, Diagnostic> {
        let probe = probe(token, &self.names);
        if let [name] = probe.parts.as_slice() {
            if let Some(probes) = self.groups.get(name) {
                return Ok(probes.clone());
            }
            if self.filters.contains_key(name) {
                return Err(Diagnostic::new(
                    Code::InvalidProbe,
                    probe.span,
                    format!("`{name}` is a filter, not a probe group"),
                )
                .with_note(format!(
                    "use it in a predicate, as in `PROBE /{name}/ {{ ... }}`"
                )));
            }
        }
        Ok(vec![probe])
    }

    // Parses the expression of a predicate, where filters can be used.
    fn predicate(&mut self) -> Result<Expr, Diagnostic> {
        let outer = std::mem::replace(&mut self.in_predicate, true);
        let expr = self.values_only(Self::expr);
        self.in_predicate = outer;
        expr
    }

    // Parses `[expr, ...]`, which must not be empty.
    fn bracketed_keys(&mut self) -> Result<Vec<Expr>, Diagnostic> {
        self.expect(TokenKind::LBracket, "`[`")?;
        if self.peek()?.kind == TokenKind::RBracket {
            let close = self.peek()?.clone();
            return Err(self.unexpected(&close, "a key"));
        }
        Ok(self.list(TokenKind::RBracket, "`]` to end the key")?.0)
    }

    fn probe_block(&mut self, first: Token) -> Result<ProbeBlock, Diagnostic> {
        let first_span = first.span;
        let (mut probes, mut seen) = (Vec::new(), HashSet::new());
        add_probes(&mut probes, &mut seen, self.probes_of(first)?);
        while self.peek()?.kind == TokenKind::Comma {
            let comma = self.bump()?;
            let token = self.probe_token()?;
            if token.kind == TokenKind::Eof {
                return Err(Diagnostic::new(
                    Code::ExpectedProbe,
                    token.span,
                    "expected another probe after `,`",
                )
                .with_note(format!("the `,` is on line {}", self.line(comma.span))));
            }
            add_probes(&mut probes, &mut seen, self.probes_of(token)?);
        }

        let predicate = if self.peek()?.kind == TokenKind::Slash {
            self.bump()?;
            let predicate = self.predicate()?;
            self.expect(TokenKind::Slash, "`/` to end the predicate")?;
            Some(predicate)
        } else {
            None
        };

        let body = self.block()?;
        let span = first_span.to(body.span);
        Ok(ProbeBlock {
            probes,
            predicate,
            body,
            order: self.next_order(),
            span,
        })
    }

    fn next_order(&mut self) -> u32 {
        self.order += 1;
        self.order
    }

    fn block(&mut self) -> Result<Block, Diagnostic> {
        self.block_after("`{` to start the probe's actions")
    }

    // Parses a `{ ... }` block. `expected` describes what the `{` starts, for
    // the error if it is missing.
    fn block_after(&mut self, expected: &str) -> Result<Block, Diagnostic> {
        let open = self.expect(TokenKind::LBrace, expected)?;
        self.nest(open.span, false)?;
        let mut stmts = Vec::new();
        let mut open_end = false;
        loop {
            let token = self.peek()?;
            match token.kind {
                TokenKind::RBrace => {
                    let close = self.bump()?;
                    self.ends_open = open_end;
                    self.unnest(false);
                    return Ok(Block {
                        stmts,
                        span: open.span.to(close.span),
                    });
                }
                TokenKind::Semi => {
                    self.bump()?;
                    open_end = false;
                }
                TokenKind::Eof => {
                    let token = token.clone();
                    return Err(self
                        .unexpected(&token, "`}` to close the block")
                        .with_note(format!("the block starts on line {}", self.line(open.span))));
                }
                _ => {
                    open_end = self.stmt_into(&mut stmts, Self::stmt)?;
                    let braced = open_end
                        && matches!(
                            stmts.last().map(|s| &s.kind),
                            Some(
                                StmtKind::If { .. }
                                    | StmtKind::For { .. }
                                    | StmtKind::ForMap { .. }
                            )
                        );
                    // An `if` or `for` ends with its `}` and doesn't need a
                    // `;`.
                    if braced {
                        continue;
                    }
                    let next = self.peek()?;
                    if !matches!(next.kind, TokenKind::Semi | TokenKind::RBrace) {
                        let next = next.clone();
                        return Err(self.unexpected(&next, "`;` or `}` after the statement"));
                    }
                }
            }
        }
    }

    // Parses a statement. Returns `None` if it is only the use of a macro,
    // whose statements are already in `before`.
    fn stmt(&mut self) -> Result<Option<Stmt>, Diagnostic> {
        if let Some(used) = self.next_macro()? {
            let no_value = used.value.is_none();
            let start = self.peek()?.span;
            if no_value {
                self.use_macro()?;
                return Ok(None);
            }
            let stmt = self.simple_stmt()?;
            // If a macro is used as a statement, its value isn't used, unless
            // this is the value of the macro being declared.
            let whole = self
                .last_use
                .is_some_and(|used| used.start == start.start && used == stmt.span);
            let level = self.declaring.as_ref().map(|(_, level)| *level);
            let gives = level == Some(self.nesting) && self.peek()?.kind == TokenKind::RBrace;
            let does_nothing = self.before.as_ref().is_none_or(Vec::is_empty);
            let unused =
                matches!(&stmt.kind, StmtKind::Expr(e) if !matches!(e.kind, ExprKind::Call { .. }));
            return Ok((!(whole && unused) || gives || does_nothing).then_some(stmt));
        }
        self.other_stmt().map(Some)
    }

    fn other_stmt(&mut self) -> Result<Stmt, Diagnostic> {
        if matches!(&self.peek()?.kind, TokenKind::Ident(w) if w == "if")
            && self.peek2()?.kind == TokenKind::LParen
        {
            return self.if_stmt();
        }
        if matches!(&self.peek()?.kind, TokenKind::Ident(w) if w == "for")
            && matches!(self.peek2()?.kind, TokenKind::Var(_))
        {
            return self.for_stmt();
        }
        if matches!(&self.peek()?.kind, TokenKind::Ident(w) if w == "for")
            && matches!(self.peek2()?.kind, TokenKind::LParen)
        {
            return self.for_map();
        }
        if matches!(&self.peek()?.kind, TokenKind::Ident(w) if w == "break" || w == "continue")
            && matches!(self.peek2()?.kind, TokenKind::Semi | TokenKind::RBrace)
        {
            let token = self.bump()?;
            let (kind, does) = match &token.kind {
                TokenKind::Ident(w) if w == "break" => (StmtKind::Break, "leaves"),
                _ => (StmtKind::Continue, "goes on to the next pass of"),
            };
            if self.loops == 0 {
                return Err(Diagnostic::new(
                    Code::UnexpectedToken,
                    token.span,
                    format!(
                        "{} {does} a `for` loop, but this isn't in one",
                        token.kind.describe()
                    ),
                ));
            }
            return Ok(Stmt {
                kind,
                span: token.span,
            });
        }
        if matches!(&self.peek()?.kind, TokenKind::Ident(w) if w == "return")
            && matches!(self.peek2()?.kind, TokenKind::Semi | TokenKind::RBrace)
        {
            let span = self.bump()?.span;
            if self.declaring.is_some() {
                return Err(Diagnostic::new(
                    Code::Unsupported,
                    span,
                    "a macro can't `return` from the block that uses it",
                )
                .with_note("a macro's value is its last expression, with no `;` after it"));
            }
            return Ok(Stmt {
                kind: StmtKind::Return,
                span,
            });
        }
        self.simple_stmt()
    }

    // Parses an expression or an assignment.
    fn simple_stmt(&mut self) -> Result<Stmt, Diagnostic> {
        let expr = self.expr()?;
        let Some(op) = assign_op(&self.peek()?.kind) else {
            let span = expr.span;
            return Ok(Stmt {
                kind: StmtKind::Expr(expr),
                span,
            });
        };
        self.bump()?;
        let target = place(expr)?;
        let value = self.expr()?;
        let span = target.span().to(value.span);
        Ok(Stmt {
            kind: StmtKind::Assign { target, op, value },
            span,
        })
    }

    // Parses `for $i in 0..4 { ... }`.
    fn for_stmt(&mut self) -> Result<Stmt, Diagnostic> {
        let start_span = self.bump()?.span;
        let token = self.bump()?;
        let TokenKind::Var(var) = token.kind else {
            unreachable!("checked by the caller")
        };
        let word = self.bump()?;
        if !matches!(&word.kind, TokenKind::Ident(w) if w == "in") {
            return Err(self.unexpected(&word, "`in`, as in `for $i in 0..4`"));
        }
        let start = self.expr()?;
        self.expect(
            TokenKind::DotDot,
            "`..` between the loop's first and last values",
        )?;
        let end = self.expr()?;
        self.loops += 1;
        let body = self.block_after("`{` to start the loop's body");
        self.loops -= 1;
        let body = body?;
        let span = start_span.to(body.span);
        Ok(Stmt {
            kind: StmtKind::For {
                var,
                start,
                end,
                body,
            },
            span,
        })
    }

    // Parses `for ($key, ..., $value) in @map { ... }`.
    fn for_map(&mut self) -> Result<Stmt, Diagnostic> {
        let start = self.bump()?.span;
        self.expect(TokenKind::LParen, "`(`")?;
        let mut vars = Vec::new();
        loop {
            let token = self.bump()?;
            let TokenKind::Var(var) = token.kind else {
                return Err(self
                    .unexpected(&token, "a variable for part of the key or for the value")
                    .with_note("as in `for ($comm, $count) in @calls { ... }`"));
            };
            vars.push((var, token.span));
            let token = self.bump()?;
            match token.kind {
                TokenKind::Comma => {}
                TokenKind::RParen => break,
                _ => return Err(self.unexpected(&token, "`,` or `)`")),
            }
        }
        let word = self.bump()?;
        if !matches!(&word.kind, TokenKind::Ident(w) if w == "in") {
            return Err(self.unexpected(&word, "`in`, as in `for ($key, $value) in @map`"));
        }
        let token = self.bump()?;
        let TokenKind::Map(map) = token.kind else {
            return Err(self.unexpected(&token, "a map such as `@name`"));
        };
        self.loops += 1;
        let body = self.block_after("`{` to start the loop's body");
        self.loops -= 1;
        let body = body?;
        let span = start.to(body.span);
        Ok(Stmt {
            kind: StmtKind::ForMap {
                vars,
                map,
                map_span: token.span,
                body,
            },
            span,
        })
    }

    // Parses `if (cond) { ... }`, followed by `else { ... }` or `else if ...`
    // if there is one.
    fn if_stmt(&mut self) -> Result<Stmt, Diagnostic> {
        let start = self.bump()?.span;
        self.expect(TokenKind::LParen, "`(` before the condition")?;
        let cond = self.expr()?;
        self.expect(TokenKind::RParen, "`)` after the condition")?;
        let then = self.block_after("`{` to start what runs if the condition holds")?;
        let mut span = start.to(then.span);
        let otherwise = if matches!(&self.peek()?.kind, TokenKind::Ident(w) if w == "else") {
            self.bump()?;
            let block = if matches!(&self.peek()?.kind, TokenKind::Ident(w) if w == "if") {
                let mut stmts = Vec::new();
                self.stmt_into(&mut stmts, |parser| parser.if_stmt().map(Some))?;
                let span = stmts[stmts.len() - 1].span;
                Block { stmts, span }
            } else {
                self.block_after("`{` or `if` after `else`")?
            };
            span = span.to(block.span);
            Some(block)
        } else {
            None
        };
        Ok(Stmt {
            kind: StmtKind::If {
                cond,
                then,
                otherwise,
            },
            span,
        })
    }

    // Parses an expression, and checks the depth of the whole tree at the end.
    // `depth` only follows the current path, so it doesn't include, for
    // example, the depth of a filter or of a deep left side.
    fn expr(&mut self) -> Result<Expr, Diagnostic> {
        self.exprs += 1;
        let expr = self.expr_here();
        self.exprs -= 1;
        let expr = expr?;
        if self.exprs == 0 && tree_depth(&expr) > MAX_DEPTH {
            return Err(self.too_deep(expr.span));
        }
        Ok(expr)
    }

    fn expr_here(&mut self) -> Result<Expr, Diagnostic> {
        let cond = self.binary(0)?;
        if self.peek()?.kind != TokenKind::Question {
            return Ok(cond);
        }
        let question = self.bump()?;
        self.nest(question.span, true)?;
        let then = self.values_only(Self::expr)?;
        self.expect(
            TokenKind::Colon,
            "`:` and the value if the condition is false",
        )?;
        // These group from right to left, so `a ? b : c ? d : e` is
        // `a ? b : (c ? d : e)`.
        let otherwise = self.values_only(Self::expr)?;
        self.unnest(true);
        let span = cond.span.to(otherwise.span);
        Ok(Expr {
            kind: ExprKind::Cond {
                cond: Box::new(cond),
                then: Box::new(then),
                otherwise: Box::new(otherwise),
            },
            span,
        })
    }

    // Pratt parsing: keep adding operators to `lhs` while they bind at least
    // as tightly as `min_power`. The right side is parsed one level tighter,
    // which makes every operator left-associative.
    fn binary(&mut self, min_power: u8) -> Result<Expr, Diagnostic> {
        let mut lhs = self.unary()?;
        // Each operator in a chain makes the tree one level deeper.
        let depth = self.depth;
        while let Some((op, power)) = binary_op(&self.peek()?.kind) {
            if power < min_power {
                break;
            }
            // A `/` followed by `{` ends a predicate. It can't be a division,
            // because no expression starts with `{`. The same goes for a `/`
            // followed by `->` or `with`, which ends the predicate of a pair's
            // start.
            if op == BinaryOp::Div {
                let ends_predicate = match &self.peek2()?.kind {
                    TokenKind::LBrace | TokenKind::Arrow => true,
                    TokenKind::Ident(word) => word == "with",
                    _ => false,
                };
                if ends_predicate {
                    break;
                }
            }
            let token = self.bump()?;
            self.deeper(token.span)?;
            let rhs = if matches!(op, BinaryOp::And | BinaryOp::Or) {
                self.values_only(|parser| parser.binary(power + 1))?
            } else {
                self.binary(power + 1)?
            };
            let span = lhs.span.to(rhs.span);
            lhs = Expr {
                kind: ExprKind::Binary {
                    op,
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                },
                span,
            };
        }
        self.depth = depth;
        Ok(lhs)
    }

    fn unary(&mut self) -> Result<Expr, Diagnostic> {
        let start = self.peek()?.span;
        // Parentheses also get here. They recurse in the parser, but don't
        // create a node in the tree.
        self.nest(start, false)?;

        if let Some(to) = self.cast_type()? {
            self.deeper(start)?;
            let operand = self.unary()?;
            let span = start.to(operand.span);
            self.depth -= 1;
            self.unnest(false);
            return Ok(Expr {
                kind: ExprKind::Cast {
                    to,
                    operand: Box::new(operand),
                },
                span,
            });
        }

        let op = match self.peek()?.kind {
            TokenKind::Minus => Some(UnaryOp::Neg),
            TokenKind::Bang => Some(UnaryOp::Not),
            TokenKind::Tilde => Some(UnaryOp::BitNot),
            _ => None,
        };
        let expr = match op {
            Some(op) => {
                self.bump()?;
                self.deeper(start)?;
                let operand = self.unary()?;
                self.depth -= 1;
                let span = start.to(operand.span);
                Expr {
                    kind: ExprKind::Unary {
                        op,
                        operand: Box::new(operand),
                    },
                    span,
                }
            }
            None => self.postfix()?,
        };

        self.unnest(false);
        Ok(expr)
    }

    // Reads `(u32)` or `(struct NAME *)`, if that comes next. A name in
    // parentheses that isn't a type, such as `(pid)`, isn't read.
    fn cast_type(&mut self) -> Result<Option<CastType>, Diagnostic> {
        if self.peek()?.kind != TokenKind::LParen {
            return Ok(None);
        }
        self.fill(3)?;
        if let (TokenKind::Ident(name), TokenKind::RParen) =
            (&self.peeked[1].kind, &self.peeked[2].kind)
            && let Some(to) = CastType::int(name)
        {
            for _ in 0..3 {
                self.bump()?;
            }
            return Ok(Some(to));
        }
        if !matches!(&self.peeked[1].kind, TokenKind::Ident(word) if word == "struct") {
            return Ok(None);
        }
        self.bump()?;
        self.bump()?;
        let token = self.bump()?;
        let TokenKind::Ident(name) = token.kind else {
            return Err(self.unexpected(&token, "a struct name after `struct`"));
        };
        self.expect(
            TokenKind::Star,
            "`*`: only pointers to structs can be cast to",
        )?;
        self.expect(TokenKind::RParen, "`)` to end the cast")?;
        Ok(Some(CastType::Struct(name)))
    }

    fn postfix(&mut self) -> Result<Expr, Diagnostic> {
        let mut expr = self.primary()?;
        // Each member or index makes the tree one level deeper.
        let depth = self.depth;
        loop {
            if matches!(
                self.peek()?.kind,
                TokenKind::Dot | TokenKind::Arrow | TokenKind::LBracket
            ) {
                let span = self.peek()?.span;
                self.deeper(span)?;
            }
            match self.peek()?.kind {
                TokenKind::Dot | TokenKind::Arrow => {
                    let arrow = self.bump()?.kind == TokenKind::Arrow;
                    let token = self.bump()?;
                    // `t.0`, an element of a tuple.
                    if let (TokenKind::Int(index), false) = (&token.kind, arrow) {
                        let span = expr.span.to(token.span);
                        expr = Expr {
                            kind: ExprKind::TupleElement {
                                base: Box::new(expr),
                                index: *index,
                            },
                            span,
                        };
                        continue;
                    }
                    let TokenKind::Ident(field) = token.kind else {
                        let after = if arrow { "->" } else { "." };
                        return Err(
                            self.unexpected(&token, &format!("a field name after `{after}`"))
                        );
                    };
                    let span = expr.span.to(token.span);
                    expr = Expr {
                        kind: ExprKind::Field {
                            base: Box::new(expr),
                            field,
                            arrow,
                        },
                        span,
                    };
                }
                TokenKind::LBracket => {
                    self.bump()?;
                    let mut index = vec![self.expr()?];
                    while self.peek()?.kind == TokenKind::Comma {
                        self.bump()?;
                        index.push(self.expr()?);
                    }
                    let close = self.expect(TokenKind::RBracket, "`]` to end the index")?;
                    let span = expr.span.to(close.span);
                    expr = Expr {
                        kind: ExprKind::Index {
                            base: Box::new(expr),
                            index,
                        },
                        span,
                    };
                }
                _ => {
                    self.depth = depth;
                    return Ok(expr);
                }
            }
        }
    }

    fn primary(&mut self) -> Result<Expr, Diagnostic> {
        if self.next_macro()?.is_some() {
            let name = self.peek()?.kind.describe();
            let (value, span) = self.use_macro()?;
            return value.ok_or_else(|| {
                Diagnostic::new(
                    Code::TypeMismatch,
                    span,
                    format!("macro {name} gives no value"),
                )
                .with_note("a macro's value is its last expression, with no `;` after it")
            });
        }
        let token = self.bump()?;
        let (kind, span) = match token.kind {
            TokenKind::Int(value) => (ExprKind::Int(value), token.span),
            TokenKind::Str(value) => (ExprKind::Str(value), token.span),
            TokenKind::Var(name) => (ExprKind::Var(name), token.span),
            TokenKind::Ident(name) if self.peek()?.kind == TokenKind::LParen => {
                if self.declaring.as_ref().is_some_and(|(own, _)| *own == name) {
                    return Err(Diagnostic::new(
                        Code::Unsupported,
                        token.span,
                        format!("macro `{name}` can't use itself"),
                    )
                    .with_note("a `for` loop can repeat something"));
                }
                self.bump()?;
                let (args, close) = if TYPE_FUNCTIONS.contains(&name.as_str()) {
                    self.type_args()?
                } else {
                    self.list(TokenKind::RParen, "`)` to end the arguments")?
                };
                (call(name, args, token.span.to(close)), token.span.to(close))
            }
            // `self->name` is a variable for each thread. It becomes the map
            // `@self->name[tid]`, whose name can't clash because a map named
            // in a script can't contain `->`.
            TokenKind::Ident(name) if name == "self" && self.peek()?.kind == TokenKind::Arrow => {
                self.bump()?;
                let field = self.bump()?;
                let TokenKind::Ident(field_name) = field.kind else {
                    return Err(self.unexpected(&field, "a variable name after `self->`"));
                };
                let span = token.span.to(field.span);
                let tid = Expr {
                    kind: ExprKind::Ident("tid".to_string()),
                    span,
                };
                (
                    ExprKind::Map {
                        name: Some(format!("{THREAD_PREFIX}{field_name}")),
                        keys: vec![tid],
                    },
                    span,
                )
            }
            TokenKind::Ident(name) if self.filters.contains_key(&name) => {
                if !self.in_predicate {
                    return Err(Diagnostic::new(
                        Code::Unsupported,
                        token.span,
                        format!("filter `{name}` can only be used in a predicate"),
                    )
                    .with_note(format!("as in `PROBE /{name}/ {{ ... }}`")));
                }
                let filter = &self.filters[&name];
                self.expanded += filter.size;
                if self.expanded > MAX_EXPANSION {
                    return Err(expands_too_much(token.span));
                }
                // Keep the spans of the filter's own expression, so that
                // errors point at its text.
                let filter = filter.expr.clone();
                (filter.kind, filter.span)
            }
            TokenKind::Ident(name) if self.groups.contains_key(&name) => {
                return Err(Diagnostic::new(
                    Code::UnknownName,
                    token.span,
                    format!("`{name}` is a probe group, not a value"),
                ));
            }
            TokenKind::Ident(name) if self.macros.contains_key(&name) => {
                return Err(Diagnostic::new(
                    Code::UnknownName,
                    token.span,
                    format!("`{name}` is a macro, used as `{name}(...)`"),
                ));
            }
            TokenKind::Ident(name) if name == "true" || name == "false" => {
                (ExprKind::Int(u64::from(name == "true")), token.span)
            }
            TokenKind::Ident(name) => (ExprKind::Ident(name), token.span),
            TokenKind::Map(name) if self.peek()?.kind == TokenKind::LBracket => {
                self.bump()?;
                if self.peek()?.kind == TokenKind::RBracket {
                    let close = self.peek()?.clone();
                    return Err(self.unexpected(&close, "a map key"));
                }
                let (keys, close) = self.list(TokenKind::RBracket, "`]` to end the map key")?;
                (ExprKind::Map { name, keys }, token.span.to(close))
            }
            TokenKind::Map(name) => (
                ExprKind::Map {
                    name,
                    keys: Vec::new(),
                },
                token.span,
            ),
            TokenKind::LParen => {
                let inner = self.expr()?;
                if self.peek()?.kind != TokenKind::Comma {
                    let close = self.expect(TokenKind::RParen, "`)` to close the `(`")?;
                    return Ok(Expr {
                        kind: inner.kind,
                        span: token.span.to(close.span),
                    });
                }
                // `(a, b, ...)`, a tuple.
                self.bump()?;
                let (mut rest, close) = self.list(TokenKind::RParen, "`)` to end the tuple")?;
                rest.insert(0, inner);
                (ExprKind::Tuple(rest), token.span.to(close))
            }
            _ => return Err(self.unexpected(&token, "an expression")),
        };
        Ok(Expr { kind, span })
    }

    // Parses comma-separated expressions up to and including `close`. The
    // opening bracket has already been read. Returns the expressions and the
    // span of the closing token.
    fn list(&mut self, close: TokenKind, expected: &str) -> Result<(Vec<Expr>, Span), Diagnostic> {
        let mut items = Vec::new();
        if self.peek()?.kind == close {
            return Ok((items, self.bump()?.span));
        }
        loop {
            items.push(self.expr()?);
            let token = self.bump()?;
            if token.kind == close {
                return Ok((items, token.span));
            }
            if token.kind != TokenKind::Comma {
                return Err(self.unexpected(&token, &format!("`,` or {expected}")));
            }
        }
    }

    // Parses the arguments of a function in `TYPE_FUNCTIONS`, after its `(`.
    // Here `struct NAME` can be used as a type.
    fn type_args(&mut self) -> Result<(Vec<Expr>, Span), Diagnostic> {
        let mut args = Vec::new();
        if self.peek()?.kind == TokenKind::RParen {
            return Ok((args, self.bump()?.span));
        }
        loop {
            let struct_type = matches!(&self.peek()?.kind, TokenKind::Ident(w) if w == "struct")
                && matches!(self.peek2()?.kind, TokenKind::Ident(_));
            if struct_type {
                let start = self.bump()?.span;
                let token = self.bump()?;
                let TokenKind::Ident(name) = token.kind else {
                    unreachable!("peeked an identifier")
                };
                args.push(Expr {
                    kind: ExprKind::StructType(name),
                    span: start.to(token.span),
                });
            } else {
                args.push(self.expr()?);
            }
            let token = self.bump()?;
            match token.kind {
                TokenKind::RParen => return Ok((args, token.span)),
                TokenKind::Comma => {}
                _ => return Err(self.unexpected(&token, "`,` or `)` to end the arguments")),
            }
        }
    }

    // Reads a probe. This must only be called when nothing has been read
    // ahead, because the lexer reads probes differently from ordinary tokens.
    fn probe_token(&mut self) -> Result<Token, Diagnostic> {
        assert!(
            self.peeked.is_empty(),
            "probe_token called after reading ahead {:?}",
            self.peeked
        );
        self.lexer.probe_spec()
    }

    fn peek(&mut self) -> Result<&Token, Diagnostic> {
        self.fill(1)?;
        Ok(&self.peeked[0])
    }

    fn peek2(&mut self) -> Result<&Token, Diagnostic> {
        self.fill(2)?;
        Ok(&self.peeked[1])
    }

    fn fill(&mut self, n: usize) -> Result<(), Diagnostic> {
        while self.peeked.len() < n {
            let token = self.lexer.next_token()?;
            self.peeked.push_back(token);
        }
        Ok(())
    }

    fn bump(&mut self) -> Result<Token, Diagnostic> {
        self.fill(1)?;
        self.tokens += 1;
        Ok(self.peeked.pop_front().expect("fill(1) read a token"))
    }

    // Checks that the parser may go one level deeper, and also the tree if
    // `node` is set. The caller must undo this when it is done.
    fn nest(&mut self, span: Span, node: bool) -> Result<(), Diagnostic> {
        self.nesting += 1;
        if self.nesting > MAX_NESTING {
            return Err(self.nested_too_deep(span));
        }
        if node {
            self.deeper(span)?;
        }
        Ok(())
    }

    fn nested_too_deep(&self, span: Span) -> Diagnostic {
        Diagnostic::new(
            Code::NestingTooDeep,
            span,
            format!("the script is nested more than {MAX_NESTING} levels deep here"),
        )
        .with_note("each parenthesis, unary operator, cast, `?:` and block counts a level, as do those in a macro it uses")
    }

    fn unnest(&mut self, node: bool) {
        self.nesting -= 1;
        if node {
            self.depth -= 1;
        }
    }

    // Checks that the tree may go one level deeper. The caller must undo this
    // when it is done.
    fn deeper(&mut self, span: Span) -> Result<(), Diagnostic> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(self.too_deep(span));
        }
        Ok(())
    }

    fn too_deep(&self, span: Span) -> Diagnostic {
        Diagnostic::new(
            Code::NestingTooDeep,
            span,
            format!("this goes more than {MAX_DEPTH} operations deep"),
        )
        .with_note(
            "each operator, cast, member, index and `?:` counts one, and a filter or macro as \
             many as its expression; variables can hold parts of it",
        )
    }

    fn expect(&mut self, kind: TokenKind, expected: &str) -> Result<Token, Diagnostic> {
        let token = self.bump()?;
        if token.kind == kind {
            Ok(token)
        } else {
            Err(self.unexpected(&token, expected))
        }
    }

    fn unexpected(&self, token: &Token, expected: &str) -> Diagnostic {
        Diagnostic::new(
            Code::UnexpectedToken,
            token.span,
            format!("expected {expected}, found {}", token.kind.describe()),
        )
    }

    fn line(&self, span: Span) -> usize {
        self.source.line_col(span).0
    }
}

impl Place {
    pub fn span(&self) -> Span {
        match self {
            Place::Map { span, .. } | Place::Var { span, .. } => *span,
        }
    }
}

// Words that start a statement, or that the parser handles itself.
const KEYWORDS: [&str; 9] = [
    "if", "else", "for", "in", "break", "continue", "return", "self", "struct",
];

fn expands_too_much(span: Span) -> Diagnostic {
    Diagnostic::new(
        Code::ExpressionTooComplex,
        span,
        format!(
            "filters and macros add more than {MAX_EXPANSION} tokens to the script where they are used"
        ),
    )
    .with_note("each use copies the whole filter or macro, including those it uses")
}

// Splits a probe token into a probe. `names` has the declared names. A pair
// called `s` must keep its name in `s:end`, instead of being read as a short
// kind.
fn probe(token: Token, names: &HashMap<String, Span>) -> Probe {
    let TokenKind::Probe(spec) = token.kind else {
        unreachable!("probe_spec returned {:?}", token.kind);
    };
    let mut parts: Vec<String> = spec.split(':').map(str::to_string).collect();
    // A short kind such as `k` is only replaced before a `:`, so that a probe
    // group called `k` keeps its name.
    if parts.len() > 1 && !names.contains_key(&parts[0]) {
        parts[0] = probe_kind(&parts[0]).to_string();
    }
    Probe {
        parts,
        span: token.span,
    }
}

// Functions with arguments that can be a type, written as `struct NAME`.
const TYPE_FUNCTIONS: [&str; 3] = ["sizeof", "offsetof", "container_of"];

// Creates a call. Some calls are replaced by other expressions: `is_err(p)`,
// `container_of(p, struct X, member)`, and the map entries in
// `has_key(@m, k...)` and `delete(@m, k...)`.
fn call(name: String, args: Vec<Expr>, span: Span) -> ExprKind {
    let node = |kind| Box::new(Expr { kind, span });
    let to_u64 = |operand| ExprKind::Cast {
        to: CastType::Int {
            size: 8,
            signed: false,
        },
        operand,
    };
    match (name.as_str(), args.as_slice()) {
        // This is the kernel's IS_ERR(). Error numbers are stored as addresses
        // in the last 4095 bytes.
        ("is_err", [_]) => {
            let pointer = Box::new(args.into_iter().next().expect("one argument"));
            ExprKind::Binary {
                op: BinaryOp::Ge,
                lhs: node(to_u64(pointer)),
                rhs: node(ExprKind::Int((-4095i64) as u64)),
            }
        }
        // This is `(struct X *)((u64)p - offsetof(struct X, member))`.
        ("container_of", [_, struct_type, _]) => {
            let ExprKind::StructType(type_name) = &struct_type.kind else {
                return ExprKind::Call { name, args };
            };
            let type_name = type_name.clone();
            let mut args = args.into_iter();
            let pointer = Box::new(args.next().expect("three arguments"));
            let offset = ExprKind::Call {
                name: "offsetof".to_string(),
                args: args.collect(),
            };
            ExprKind::Cast {
                to: CastType::Struct(type_name),
                operand: node(ExprKind::Binary {
                    op: BinaryOp::Sub,
                    lhs: node(to_u64(pointer)),
                    rhs: node(offset),
                }),
            }
        }
        _ => map_call(name, args),
    }
}

// Creates a call, where `has_key(@m, k...)` and `delete(@m, k...)` become
// `has_key(@m[k...])` and `delete(@m[k...])`.
fn map_call(name: String, mut args: Vec<Expr>) -> ExprKind {
    let map_entry = matches!(name.as_str(), "has_key" | "delete")
        && args.len() > 1
        && matches!(&args[0].kind, ExprKind::Map { keys, .. } if keys.is_empty());
    if map_entry {
        let keys = args.split_off(1);
        let map = &mut args[0];
        map.span = map.span.to(keys[keys.len() - 1].span);
        if let ExprKind::Map { keys: entry, .. } = &mut map.kind {
            *entry = keys;
        }
    }
    ExprKind::Call { name, args }
}

fn place(expr: Expr) -> Result<Place, Diagnostic> {
    match expr.kind {
        ExprKind::Map { name, keys } => Ok(Place::Map {
            name,
            keys,
            span: expr.span,
        }),
        ExprKind::Var(name) => Ok(Place::Var {
            name,
            span: expr.span,
        }),
        _ => Err(Diagnostic::new(
            Code::InvalidAssignTarget,
            expr.span,
            "can't assign to this expression",
        )
        .with_note("assign to a map such as `@counts[pid]` or a variable such as `$x`")),
    }
}

fn assign_op(kind: &TokenKind) -> Option<AssignOp> {
    Some(match kind {
        TokenKind::Assign => AssignOp::Assign,
        TokenKind::PlusAssign => AssignOp::Add,
        TokenKind::MinusAssign => AssignOp::Sub,
        TokenKind::StarAssign => AssignOp::Mul,
        TokenKind::SlashAssign => AssignOp::Div,
        TokenKind::PercentAssign => AssignOp::Mod,
        TokenKind::ShlAssign => AssignOp::Shl,
        TokenKind::ShrAssign => AssignOp::Shr,
        TokenKind::AmpAssign => AssignOp::BitAnd,
        TokenKind::PipeAssign => AssignOp::BitOr,
        TokenKind::CaretAssign => AssignOp::BitXor,
        _ => return None,
    })
}

// Returns the depth of the tree of `expr`. This doesn't recurse.
fn tree_depth(expr: &Expr) -> usize {
    let mut deepest = 0;
    let mut stack = vec![(expr, 1)];
    while let Some((expr, level)) = stack.pop() {
        deepest = deepest.max(level);
        stack.extend(children(expr).into_iter().map(|child| (child, level + 1)));
    }
    deepest
}

// Adds probes to a list, except those that are already in it, because
// attaching them twice would do nothing extra. Otherwise, groups that include
// another group twice would double in size each time. `seen` has the parts of
// every probe in the list.
fn add_probes(probes: &mut Vec<Probe>, seen: &mut HashSet<Vec<String>>, more: Vec<Probe>) {
    for probe in more {
        if seen.insert(probe.parts.clone()) {
            probes.push(probe);
        }
    }
}

// Returns the binary operator for a token, and its binding power. A higher
// power binds tighter. The order is the same as in C.
fn binary_op(kind: &TokenKind) -> Option<(BinaryOp, u8)> {
    Some(match kind {
        TokenKind::OrOr => (BinaryOp::Or, 1),
        TokenKind::AndAnd => (BinaryOp::And, 2),
        TokenKind::Pipe => (BinaryOp::BitOr, 3),
        TokenKind::Caret => (BinaryOp::BitXor, 4),
        TokenKind::Amp => (BinaryOp::BitAnd, 5),
        TokenKind::EqEq => (BinaryOp::Eq, 6),
        TokenKind::NotEq => (BinaryOp::Ne, 6),
        TokenKind::Lt => (BinaryOp::Lt, 7),
        TokenKind::Le => (BinaryOp::Le, 7),
        TokenKind::Gt => (BinaryOp::Gt, 7),
        TokenKind::Ge => (BinaryOp::Ge, 7),
        TokenKind::Shl => (BinaryOp::Shl, 8),
        TokenKind::Shr => (BinaryOp::Shr, 8),
        TokenKind::Plus => (BinaryOp::Add, 9),
        TokenKind::Minus => (BinaryOp::Sub, 9),
        TokenKind::Star => (BinaryOp::Mul, 10),
        TokenKind::Slash => (BinaryOp::Div, 10),
        TokenKind::Percent => (BinaryOp::Mod, 10),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;

    // Formats a script as compact S-expressions, so that tests can describe
    // the shape of the tree in one line.
    fn sexpr(script: &Script) -> String {
        let mut out = String::new();
        let keys = |keys: &Option<Vec<Expr>>| match keys {
            Some(keys) => format!("[{}]", keys.iter().map(expr).collect::<Vec<_>>().join(" ")),
            None => String::new(),
        };
        for pair in &script.pairs {
            write!(
                out,
                "(pair {}{}{} {}{}",
                if pair.nested { "nested " } else { "" },
                pair.name,
                keys(&pair.keys),
                pair.start
                    .probes
                    .iter()
                    .map(|p| p.parts.join(":"))
                    .collect::<Vec<_>>()
                    .join(","),
                keys(&pair.start.keys)
            )
            .unwrap();
            if let Some(predicate) = &pair.start.predicate {
                write!(out, " /{}/", expr(predicate)).unwrap();
            }
            for (name, value) in &pair.captures {
                write!(out, " ({name} {})", expr(value)).unwrap();
            }
            write!(
                out,
                " -> {}{})",
                pair.end
                    .probes
                    .iter()
                    .map(|p| p.parts.join(":"))
                    .collect::<Vec<_>>()
                    .join(","),
                keys(&pair.end.keys)
            )
            .unwrap();
        }
        for block in &script.probes {
            let probes: Vec<_> = block.probes.iter().map(|p| p.parts.join(":")).collect();
            write!(out, "(probe [{}]", probes.join(" ")).unwrap();
            if let Some(predicate) = &block.predicate {
                write!(out, " /{}/", expr(predicate)).unwrap();
            }
            for stmt in &block.body.stmts {
                out.push(' ');
                out.push_str(&statement(stmt));
            }
            out.push(')');
        }
        out
    }

    fn statement(stmt: &Stmt) -> String {
        let block = |b: &Block| b.stmts.iter().map(statement).collect::<Vec<_>>().join(" ");
        match &stmt.kind {
            StmtKind::Expr(e) => expr(e),
            StmtKind::If {
                cond,
                then,
                otherwise,
            } => match otherwise {
                Some(o) => format!("(if {} [{}] [{}])", expr(cond), block(then), block(o)),
                None => format!("(if {} [{}])", expr(cond), block(then)),
            },
            StmtKind::Assign { target, op, value } => {
                let target = match target {
                    Place::Map { name, keys, .. } => map(name, keys),
                    Place::Var { name, .. } => format!("${name}"),
                };
                format!("({op:?} {target} {})", expr(value))
            }
            StmtKind::For {
                var,
                start,
                end,
                body,
            } => format!(
                "(for ${var} {} {} [{}])",
                expr(start),
                expr(end),
                block(body)
            ),
            StmtKind::ForMap {
                vars, map, body, ..
            } => format!(
                "(for {} @{} [{}])",
                vars.iter()
                    .map(|(name, _)| format!("${name}"))
                    .collect::<Vec<_>>()
                    .join(" "),
                map.as_deref().unwrap_or_default(),
                block(body)
            ),
            StmtKind::Break => "break".to_string(),
            StmtKind::Continue => "continue".to_string(),
            StmtKind::Return => "return".to_string(),
            StmtKind::PairStart { .. } | StmtKind::PairEnd { .. } => {
                unreachable!("the parser doesn't make these")
            }
        }
    }

    fn expr(e: &Expr) -> String {
        match &e.kind {
            ExprKind::Int(v) => v.to_string(),
            ExprKind::Str(s) => format!("{s:?}"),
            ExprKind::Ident(name) => name.clone(),
            ExprKind::StructType(name) => format!("struct-{name}"),
            ExprKind::Var(name) => format!("${name}"),
            ExprKind::Map { name, keys } => map(name, keys),
            ExprKind::Call { name, args } => {
                let args: Vec<_> = args.iter().map(expr).collect();
                format!("({name} {})", args.join(" ")).replace(" )", ")")
            }
            ExprKind::Field { base, field, arrow } => {
                format!(
                    "({} {} {field})",
                    if *arrow { "->" } else { "." },
                    expr(base)
                )
            }
            ExprKind::Index { base, index } => {
                let index: Vec<String> = index.iter().map(expr).collect();
                format!("([] {} {})", expr(base), index.join(" "))
            }
            ExprKind::Unary { op, operand } => format!("({op:?} {})", expr(operand)),
            ExprKind::Cast { to, operand } => format!("(cast {to:?} {})", expr(operand)),
            ExprKind::Tuple(items) => {
                let items: Vec<String> = items.iter().map(expr).collect();
                format!("(tuple {})", items.join(" "))
            }
            ExprKind::TupleElement { base, index } => format!("(. {} {index})", expr(base)),
            ExprKind::Cond {
                cond,
                then,
                otherwise,
            } => {
                format!("(? {} {} {})", expr(cond), expr(then), expr(otherwise))
            }
            ExprKind::Binary { op, lhs, rhs } => {
                format!("({} {} {})", op.as_str(), expr(lhs), expr(rhs))
            }
        }
    }

    fn map(name: &Option<String>, keys: &[Expr]) -> String {
        let name = format!("@{}", name.as_deref().unwrap_or(""));
        if keys.is_empty() {
            return name;
        }
        let keys: Vec<_> = keys.iter().map(expr).collect();
        format!("{name}[{}]", keys.join(" "))
    }

    fn parse_ok(text: &str) -> String {
        let source = Source::new("-e", text).unwrap();
        match parse(&source) {
            Ok(script) => sexpr(&script),
            Err(err) => panic!("{}", err.render(&source)),
        }
    }

    fn parse_err(text: &str) -> Diagnostic {
        let source = Source::new("-e", text).unwrap();
        parse(&source).expect_err("parsing should have failed")
    }

    // Parses a single expression by wrapping it in a probe body.
    fn parse_expr(text: &str) -> String {
        let out = parse_ok(&format!("BEGIN {{ {text} }}"));
        out.strip_prefix("(probe [BEGIN] ")
            .and_then(|s| s.strip_suffix(')'))
            .unwrap()
            .to_string()
    }

    #[test]
    fn parses_the_milestone_one_script() {
        assert_eq!(
            parse_ok("tracepoint:raw_syscalls:sys_enter /pid != 0/ { @[comm] = count(); }"),
            "(probe [tracepoint:raw_syscalls:sys_enter] /(!= pid 0)/ (Assign @[comm] (count)))"
        );
    }

    #[test]
    fn parses_several_blocks_and_probe_lists() {
        assert_eq!(
            parse_ok("BEGIN { 1 }\nkprobe:a, kprobe:b* { @x += 2; $y = @x; }"),
            "(probe [BEGIN] 1)(probe [kprobe:a kprobe:b*] (Add @x 2) (Assign $y @x))"
        );
        assert_eq!(
            parse_ok("BEGIN { $a <<= 1; $a >>= 2; $a &= 3; $a |= 4; $a ^= 5; }"),
            "(probe [BEGIN] (Shl $a 1) (Shr $a 2) (BitAnd $a 3) (BitOr $a 4) (BitXor $a 5))"
        );
    }

    #[test]
    fn splits_probes_at_colons() {
        let source = Source::new("-e", "tracepoint:raw_syscalls:sys_enter {}").unwrap();
        let script = parse(&source).unwrap();
        assert_eq!(
            script.probes[0].probes[0].parts,
            ["tracepoint", "raw_syscalls", "sys_enter"]
        );
    }

    #[test]
    fn expands_short_probe_kinds() {
        assert_eq!(
            parse_ok(
                "k:vfs_read, kr:vfs_*, t:sched:sched_switch, u:/bin/bash:readline, U:/bin/x:p:n {}"
            ),
            "(probe [kprobe:vfs_read kretprobe:vfs_* tracepoint:sched:sched_switch uprobe:/bin/bash:readline usdt:/bin/x:p:n])"
        );
        assert_eq!(
            parse_ok("f:a, fr:a, ur:libc:malloc, p:hz:99 {} i:s:1 {}"),
            "(probe [fentry:a fexit:a uretprobe:libc:malloc profile:hz:99])(probe [interval:s:1])"
        );
        // Only a kind can be short. A probe group or pair called `k` keeps its
        // name.
        assert_eq!(
            parse_ok("probeset k = t:a:b\nk {}"),
            "(probe [tracepoint:a:b])"
        );
        assert!(parse_ok("pair s[tid] = t:a:b -> t:a:c\ns:end {}").ends_with("(probe [s:end])"));
    }

    #[test]
    fn reads_map_entries_given_as_arguments() {
        assert_eq!(
            parse_expr("has_key(@m, pid)"),
            parse_expr("has_key(@m[pid])")
        );
        assert_eq!(
            parse_expr("delete(@m, pid, comm)"),
            parse_expr("delete(@m[pid, comm])")
        );
        // A map that already has a key, or a different call, is unchanged, so
        // that the checker can explain the error.
        assert_eq!(parse_expr("delete(@m[1], 2)"), "(delete @m[1] 2)");
        assert_eq!(parse_expr("count(@m, 2)"), "(count @m 2)");
    }

    #[test]
    fn reads_types_and_the_calls_that_stand_for_others() {
        assert_eq!(
            parse_expr("sizeof(struct file) + offsetof(struct sock, a.b)"),
            "(+ (sizeof struct-file) (offsetof struct-sock (. a b)))"
        );
        assert_eq!(
            parse_expr("is_err(retval)"),
            "(>= (cast Int { size: 8, signed: false } retval) 18446744073709547521)"
        );
        assert_eq!(
            parse_expr("container_of(args.p, struct page, lru)"),
            "(cast Struct(\"page\") (- (cast Int { size: 8, signed: false } (. args p)) (offsetof struct-page lru)))"
        );
        // `struct` is only a type in those calls.
        assert!(
            parse_err("BEGIN { count(struct x) }")
                .message
                .contains("`x`")
        );
    }

    #[test]
    fn reads_true_and_false_as_integers() {
        assert_eq!(parse_expr("true && !false"), "(&& 1 (Not 0))");
        assert_eq!(
            parse_err("filter true = pid > 1\nk:a /true/ {}").code,
            Code::DuplicateName
        );
    }

    #[test]
    fn allows_optional_semicolons() {
        assert_eq!(parse_ok("BEGIN { }"), "(probe [BEGIN])");
        assert_eq!(parse_ok("BEGIN { ;1;; 2; }"), "(probe [BEGIN] 1 2)");
        let err = parse_err("BEGIN { 1 2 }");
        assert_eq!(
            err.message,
            "expected `;` or `}` after the statement, found `2`"
        );
    }

    #[test]
    fn follows_c_precedence() {
        assert_eq!(parse_expr("1 + 2 * 3"), "(+ 1 (* 2 3))");
        assert_eq!(parse_expr("1 - 2 - 3"), "(- (- 1 2) 3)");
        assert_eq!(
            parse_expr("a || b && c | d ^ e & f == g < h << i + j * k"),
            "(|| a (&& b (| c (^ d (& e (== f (< g (<< h (+ i (* j k))))))))))"
        );
        assert_eq!(parse_expr("(1 + 2) * 3"), "(* (+ 1 2) 3)");
        assert_eq!(parse_expr("-a * !b"), "(* (Neg a) (Not b))");
        assert_eq!(parse_expr("~~x"), "(BitNot (BitNot x))");
    }

    #[test]
    fn parses_pairs() {
        assert_eq!(
            parse_ok(
                "pair read[tid] = kprobe:vfs_read -> kretprobe:vfs_read\nread:end /read.ns > 10/ { @ = hist(read.ns); }"
            ),
            "(pair read[tid] kprobe:vfs_read -> kretprobe:vfs_read)(probe [read:end] /(> (. read ns) 10)/ (Assign @ (hist (. read ns))))"
        );
        assert_eq!(
            parse_ok(
                "pair io = tracepoint:block:a[args.dev, args.sector] with { bytes = args.bytes, op = 1 }->tracepoint:block:b[args.dev, args.sector] BEGIN {}"
            ),
            "(pair io tracepoint:block:a[(. args dev) (. args sector)] (bytes (. args bytes)) (op 1) -> tracepoint:block:b[(. args dev) (. args sector)])(probe [BEGIN])"
        );
        assert_eq!(
            parse_err("pair x[tid] = kprobe:a kretprobe:a").message,
            "expected `->` and the probe that ends the pair, found `kretprobe`"
        );
        assert_eq!(
            parse_ok(
                "pair x[tid] = kprobe:a /pid == 1/ -> kprobe:b pair y[tid] = kprobe:a /a / 2/ with { n = 1 } -> kprobe:b"
            ),
            "(pair x[tid] kprobe:a /(== pid 1)/ -> kprobe:b)(pair y[tid] kprobe:a /(/ a 2)/ (n 1) -> kprobe:b)"
        );
        assert_eq!(
            parse_ok(
                "pair nested x[tid] = kprobe:a -> kprobe:b pair nested[tid] = kprobe:a -> kprobe:b"
            ),
            "(pair nested x[tid] kprobe:a -> kprobe:b)(pair nested[tid] kprobe:a -> kprobe:b)"
        );
        assert_eq!(
            parse_err("pair x[tid] = kprobe:a -> kprobe:b /pid == 1/ x:end {}").message,
            "a pair's end probe can't have a predicate"
        );
        assert_eq!(
            parse_err("pair x[tid] kprobe:a -> kprobe:b").message,
            "expected `=` and the pair's two probes, found `kprobe`"
        );
    }

    #[test]
    fn expands_probe_groups_and_filters() {
        // Groups are expanded where they are used, in blocks, other groups and
        // pairs.
        assert_eq!(
            parse_ok(
                "probeset reads = kprobe:a, tracepoint:x:y\nprobeset all = reads, kprobe:b\nall, kprobe:c { @ = count(); }"
            ),
            "(probe [kprobe:a tracepoint:x:y kprobe:b kprobe:c] (Assign @ (count)))"
        );
        // Filters are expanded where they are used, in predicates and in other
        // filters.
        assert_eq!(
            parse_ok(
                "filter pg = comm == \"pg\"\nfilter big = pg && arg1 > 10;\nkprobe:a /!big || pid == 1/ { }"
            ),
            "(probe [kprobe:a] /(|| (Not (&& (== comm \"pg\") (> arg1 10))) (== pid 1))/)"
        );
        assert_eq!(
            parse_ok(
                "probeset s = kprobe:a, kprobe:b\nprobeset e = kretprobe:a, kretprobe:b\nfilter one = pid == 1\npair x[tid] = s /one/ -> e\nx:end /one/ { }"
            ),
            "(pair x[tid] kprobe:a,kprobe:b /(== pid 1)/ -> kretprobe:a,kretprobe:b)(probe [x:end] /(== pid 1)/)"
        );
        // The expression of a filter keeps its own spans.
        let script =
            parse(&Source::new("-e", "filter one = pid == 1\nkprobe:a /one/ { }").unwrap())
                .unwrap();
        assert_eq!(
            script.probes[0].predicate.as_ref().unwrap().span,
            Span::new(13, 21)
        );
        let err = |text: &str| {
            let d = parse_err(text);
            (d.code, d.message)
        };
        assert_eq!(
            err("filter one = pid == 1\nkprobe:a { @[one] = count(); }"),
            (
                Code::Unsupported,
                "filter `one` can only be used in a predicate".to_string()
            )
        );
        assert_eq!(
            err("filter one = pid == 1\none { }"),
            (
                Code::InvalidProbe,
                "`one` is a filter, not a probe group".to_string()
            )
        );
        assert_eq!(
            err("probeset g = kprobe:a\nkprobe:b { @[g] = count(); }"),
            (
                Code::UnknownName,
                "`g` is a probe group, not a value".to_string()
            )
        );
        assert_eq!(
            err("probeset g = kprobe:a /pid == 1/ { }").1,
            "a probe group is only a list of probes, so `g` can't have a predicate or actions here"
        );
        assert_eq!(
            err("probeset x = kprobe:a\npair x[tid] = kprobe:a -> kprobe:b"),
            (
                Code::DuplicateName,
                "`x` is already the name of a probe group, filter, macro or pair".to_string()
            )
        );
        assert_eq!(
            err("filter comm = pid == 1\nkprobe:a { }").1,
            "`comm` is a builtin, so a filter can't be called that"
        );
        assert_eq!(err("probeset g = \n").1, "expected a probe for group `g`");
    }

    #[test]
    fn parses_conditionals() {
        assert_eq!(
            parse_ok(
                "BEGIN { if (pid > 1) { @a = 1; } else if ($x) { @b = 2 } else { exit() } @c = 3; }"
            ),
            "(probe [BEGIN] (if (> pid 1) [(Assign @a 1)] [(if $x [(Assign @b 2)] [(exit)])]) (Assign @c 3))"
        );
        assert_eq!(
            parse_ok("BEGIN { if (1) { } }"),
            "(probe [BEGIN] (if 1 []))"
        );
        assert_eq!(parse_expr("a ? b : c ? d : e"), "(? a b (? c d e))");
        assert_eq!(parse_expr("a || b ? 1 + 2 : 3"), "(? (|| a b) (+ 1 2) 3)");
        assert_eq!(
            parse_err("BEGIN { if (1) @a = 1; }").message,
            "expected `{` to start what runs if the condition holds, found `@a`"
        );
        assert_eq!(
            parse_err("BEGIN { @a = 1 ? 2; }").message,
            "expected `:` and the value if the condition is false, found `;`"
        );
    }

    #[test]
    fn parses_thread_variables() {
        assert_eq!(parse_expr("self->start + 1"), "(+ @self->start[tid] 1)");
        // `self` by itself is an ordinary name, and with `.` it has an
        // ordinary field.
        assert_eq!(parse_expr("self.x"), "(. self x)");
        assert_eq!(
            parse_err("BEGIN { self->(1); }").message,
            "expected a variable name after `self->`, found `(`"
        );
    }

    #[test]
    fn parses_tuples() {
        assert_eq!(parse_expr("(1, comm)"), "(tuple 1 comm)");
        assert_eq!(parse_expr("(1 + 2, (a, b))"), "(tuple (+ 1 2) (tuple a b))");
        assert_eq!(parse_expr("(1 + 2) * 3"), "(* (+ 1 2) 3)");
        assert_eq!(parse_expr("$t.0 + @m[1].1"), "(+ (. $t 0) (. @m[1] 1))");
        assert_eq!(
            parse_err("BEGIN { $t = (1, 2; }").message,
            "expected `,` or `)` to end the tuple, found `;`"
        );
    }

    #[test]
    fn parses_casts() {
        assert_eq!(
            parse_expr("(u32)x + 1"),
            "(+ (cast Int { size: 4, signed: false } x) 1)"
        );
        assert_eq!(
            parse_expr("-(int8)x"),
            "(Neg (cast Int { size: 1, signed: true } x))"
        );
        assert_eq!(
            parse_expr("(struct file *)args.arg0->f_flags"),
            "(cast Struct(\"file\") (-> (. args arg0) f_flags))"
        );
        assert_eq!(
            parse_expr("((struct file *)args.arg0)->f_flags"),
            "(-> (cast Struct(\"file\") (. args arg0)) f_flags)"
        );
        // A name in parentheses that isn't a type is only a value.
        assert_eq!(parse_expr("(pid) + 1"), "(+ pid 1)");
        assert_eq!(parse_expr("(u7)"), "u7");
        assert_eq!(
            parse_err("BEGIN { (struct file)x }").message,
            "expected `*`: only pointers to structs can be cast to, found `)`"
        );
    }

    #[test]
    fn parses_calls_fields_and_maps() {
        assert_eq!(
            parse_expr(r#"printf("%d %s\n", pid, comm)"#),
            r#"(printf "%d %s\n" pid comm)"#
        );
        assert_eq!(
            parse_expr("hist(args.bytes / 1024)"),
            "(hist (/ (. args bytes) 1024))"
        );
        assert_eq!(parse_expr("@lat[pid, comm]"), "@lat[pid comm]");
        assert_eq!(parse_expr("a.b.c"), "(. (. a b) c)");
    }

    #[test]
    fn slash_brace_ends_the_predicate() {
        assert_eq!(
            parse_ok("BEGIN /a / 2 == 1/ { }"),
            "(probe [BEGIN] /(== (/ a 2) 1)/)"
        );
        assert_eq!(parse_ok("BEGIN /(a / b)/{}"), "(probe [BEGIN] /(/ a b)/)");
    }

    #[test]
    fn reports_an_unclosed_predicate() {
        let err = parse_err("BEGIN /pid == 1 { }");
        assert_eq!(err.code, Code::UnexpectedToken);
        assert_eq!(err.message, "expected `/` to end the predicate, found `{`");
    }

    #[test]
    fn reports_an_unclosed_block() {
        let err = parse_err("BEGIN {\n  @x = count();\n");
        assert_eq!(
            err.message,
            "expected `}` to close the block, found the end of the script"
        );
        assert_eq!(err.notes, ["the block starts on line 1"]);
    }

    #[test]
    fn reports_empty_scripts_and_missing_probes() {
        assert_eq!(parse_err("  // nothing here\n").code, Code::EmptyScript);
        assert_eq!(parse_err("{ @x = 1; }").code, Code::ExpectedProbe);
        let err = parse_err("BEGIN, { }");
        assert_eq!(err.code, Code::ExpectedProbe);
        let err = parse_err("BEGIN,");
        assert_eq!(err.message, "expected another probe after `,`");
    }

    #[test]
    fn reports_bad_assignments() {
        let err = parse_err("BEGIN { pid = 1 }");
        assert_eq!(err.code, Code::InvalidAssignTarget);
        assert_eq!(err.span, Span::new(8, 11));
        assert_eq!(
            parse_err("BEGIN { count() = 1 }").code,
            Code::InvalidAssignTarget
        );
    }

    #[test]
    fn parses_for_loops() {
        let text = parse_ok("BEGIN { for $i in 0..2 { if ($i) { continue; } break } }");
        assert!(
            text.contains("(for $i 0 2 [(if $i [continue]) break])"),
            "{text}"
        );
        assert_eq!(parse_ok("BEGIN { return; 1 }"), "(probe [BEGIN] return 1)");
        assert_eq!(
            parse_err("BEGIN { continue }").message,
            "`continue` goes on to the next pass of a `for` loop, but this isn't in one"
        );
        let err = parse_err("BEGIN { for $i in 0..2 { } break; }");
        assert_eq!(
            err.message,
            "`break` leaves a `for` loop, but this isn't in one"
        );
        assert_eq!(err.span, Span::new(27, 32));
        let text = parse_ok("BEGIN { for $i in 0..$1 + 1 { @[$i] = 1; } @ = for }");
        assert!(
            text.contains("(for $i 0 (+ $1 1) [(Assign @[$i] 1)])"),
            "{text}"
        );
        // `for` without a variable after it is still an ordinary name.
        assert!(text.contains("(Assign @ for)"), "{text}");
        assert_eq!(
            parse_err("BEGIN { for $i 0..2 { } }").message,
            "expected `in`, as in `for $i in 0..4`, found `0`"
        );
        assert_eq!(
            parse_err("BEGIN { for $i in 0, 2 { } }").message,
            "expected `..` between the loop's first and last values, found `,`"
        );
    }

    #[test]
    fn parses_indexes() {
        let text = parse_ok("BEGIN { @ = args.a[1] + x->b[2].c; }");
        assert!(
            text.contains("(+ ([] (. args a) 1) (. ([] (-> x b) 2) c))"),
            "{text}"
        );
    }

    #[test]
    fn reports_bad_indexing_and_keys() {
        assert_eq!(
            parse_err("BEGIN { @x[] = 1 }").message,
            "expected a map key, found `]`"
        );
        assert_eq!(
            parse_err("BEGIN { args.a[0 }").message,
            "expected `]` to end the index, found `}`"
        );
        assert_eq!(
            parse_err("BEGIN { f(1 2) }").message,
            "expected `,` or `)` to end the arguments, found `2`"
        );
    }

    #[test]
    fn spans_cover_each_node() {
        let text = "BEGIN /pid/ { @x[comm] = 1 + 2 }";
        let source = Source::new("-e", text).unwrap();
        let script = parse(&source).unwrap();
        let block = &script.probes[0];
        assert_eq!(&text[block.span.range()], text);
        assert_eq!(&text[block.body.span.range()], "{ @x[comm] = 1 + 2 }");
        let stmt = &block.body.stmts[0];
        assert_eq!(&text[stmt.span.range()], "@x[comm] = 1 + 2");
        let StmtKind::Assign { target, value, .. } = &stmt.kind else {
            panic!("{stmt:?}");
        };
        assert_eq!(&text[target.span().range()], "@x[comm]");
        assert_eq!(&text[value.span.range()], "1 + 2");
    }

    #[test]
    fn caps_nesting_depth() {
        // The block counts as a level, and so does reading the `1`.
        let ok = format!(
            "{}1{}",
            "(".repeat(MAX_NESTING - 2),
            ")".repeat(MAX_NESTING - 2)
        );
        parse_expr(&ok);
        let deep = format!("{}1{}", "(".repeat(MAX_NESTING), ")".repeat(MAX_NESTING));
        assert_eq!(
            parse_err(&format!("BEGIN {{ {deep} }}")).code,
            Code::NestingTooDeep
        );
        let unary = "!".repeat(10_000);
        assert_eq!(
            parse_err(&format!("BEGIN {{ {unary}1 }}")).code,
            Code::NestingTooDeep
        );
    }

    // Every kind of nesting is refused beyond its limit, and quickly, however
    // long the script is.
    #[test]
    fn refuses_deep_scripts_of_every_shape() {
        let n = 20_000;
        let shapes = [
            format!("BEGIN {{ $x = 1{}; }}", " + 1".repeat(n)),
            format!("BEGIN {{ $x = 1{}; }}", " - -1".repeat(n)),
            format!("BEGIN {{ $x = {}1; }}", "1 ? 1 : ".repeat(n)),
            format!("BEGIN {{ {}{} }}", "if (1) { ".repeat(n), "}".repeat(n)),
            format!(
                "BEGIN {{ {}{} }}",
                "for $i in 0..1 { ".repeat(n),
                "}".repeat(n)
            ),
            format!("kprobe:f {{ $x = curtask{}; }}", "->real_parent".repeat(n)),
            format!("kprobe:f {{ $x = args.a{}; }}", "[0]".repeat(n)),
            format!("BEGIN {{ $x = {}1; }}", "(u8)".repeat(n)),
            format!("kprobe:f /{}1/ {{ }}", "pid == 1 || ".repeat(n)),
            // These are chains in parentheses. Each is short, but their depths
            // add up.
            format!(
                "BEGIN {{ $x = {}1{}; }}",
                "(".repeat(40),
                format!("{})", " + 1".repeat(100)).repeat(40)
            ),
        ];
        for text in shapes {
            let start = std::time::Instant::now();
            assert_eq!(
                parse_err(&text).code,
                Code::NestingTooDeep,
                "{}",
                &text[..40]
            );
            assert!(start.elapsed() < std::time::Duration::from_secs(1));
        }
    }

    // A filter that uses another one twice doubles in size. A few lines could
    // expand to more than any memory can hold, so the expansion is limited.
    #[test]
    fn caps_how_much_filters_expand() {
        let mut text = "filter f0 = pid == 1\n".to_string();
        for i in 1..40 {
            text.push_str(&format!("filter f{i} = f{} && f{}\n", i - 1, i - 1));
        }
        text.push_str("kprobe:f /f39/ { }");
        assert_eq!(parse_err(&text).code, Code::ExpressionTooComplex);
        // In a chain of filters that each use the previous one once, the
        // depths add up.
        let mut text = "filter f0 = pid == 1\n".to_string();
        for i in 1..200 {
            text.push_str(&format!("filter f{i} = f{} && 1\n", i - 1));
        }
        text.push_str("kprobe:f /f199/ { }");
        assert_eq!(parse_err(&text).code, Code::NestingTooDeep);
    }

    // If a group includes another one twice, the list still has only one copy
    // of each probe.
    #[test]
    fn merges_probes_that_groups_repeat() {
        let mut text = "probeset g0 = kprobe:a, kprobe:b\n".to_string();
        for i in 1..64 {
            text.push_str(&format!("probeset g{i} = g{}, g{}\n", i - 1, i - 1));
        }
        text.push_str("g63, kprobe:a { }");
        assert_eq!(parse_ok(&text), "(probe [kprobe:a kprobe:b])");
    }

    // For each kind of nesting, the deepest script allowed by the parser can
    // be checked and compiled on the stack that scry uses for scripts, even in
    // a debug build.
    #[test]
    fn checks_and_compiles_the_deepest_scripts_allowed() {
        use crate::codegen::lower::{DEFAULT_MAP_ENTRIES, Options, compile};
        use crate::types::{check, target::FakeKernel};

        let shapes: [(&str, &str, &str); 7] = [
            ("kprobe:vfs_read { $x = curtask", " - pid", "; @m = $x; }"),
            ("tracepoint:a:b { $x = 1", " + args.a", "; @m = $x; }"),
            ("tracepoint:a:b /1", " || pid == args.a", "/ { @m = 1; }"),
            ("tracepoint:a:b { @m = ", "args.a ? 1 : ", "2; }"),
            (
                "kprobe:vfs_read { $x = curtask",
                "->real_parent",
                "->pid; @m = $x; }",
            ),
            (
                "tracepoint:a:b { @m = 1; ",
                "if (args.a > 1) { @m = 2; ",
                "",
            ),
            // The deepest blocks, with the deepest expression inside them.
            (
                "tracepoint:a:b { @m = 1; ",
                "if (args.a > 1) { ",
                "@m = curtask - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid - pid; ",
            ),
        ];
        for (head, repeat, tail) in shapes {
            let text = |n: usize| {
                let blocks = repeat.contains('{');
                let close = if blocks {
                    "}".repeat(n + 1)
                } else {
                    String::new()
                };
                format!("{head}{}{tail}{close}", repeat.repeat(n))
            };
            // Find the most repeats that parse.
            let mut n = 1;
            while parse(&Source::new("-e", text(n + 1)).unwrap()).is_ok() {
                n += 1;
            }
            assert!(n > 30, "{head}: only {n}");
            let text = text(n);
            crate::syntax::on_script_stack(|| {
                let source = Source::new("-e", text.as_str()).unwrap();
                let script = parse(&source).unwrap();
                let target = FakeKernel { bpf_loop: true };
                if let Ok(checked) = check(&source, &script, &target) {
                    let _ = compile(&checked.script, &Options::new(DEFAULT_MAP_ENTRIES));
                }
            })
            .unwrap();
        }
    }

    #[test]
    fn parses_map_declarations() {
        let text =
            "let @a = hash(10);\nlet @ = percpulruhash(0x10);\nBEGIN {}\nlet @b = lruhash(1);";
        let script = parse(&Source::new("-e", text).unwrap()).unwrap();
        let maps: Vec<_> = script
            .maps
            .iter()
            .map(|m| (m.name.as_deref(), m.kind, m.entries))
            .collect();
        assert_eq!(
            maps,
            [
                (Some("a"), HashKind::Hash, 10),
                (None, HashKind::PerCpuLruHash, 16),
                (Some("b"), HashKind::LruHash, 1),
            ]
        );
        assert_eq!(script.maps[0].span, Span::new(0, 18));
        for (text, message) in [
            (
                "let @a = hash(1); let @a = hash(2); BEGIN {}",
                "`@a` is already declared",
            ),
            (
                "let self->a = hash(1); BEGIN {}",
                "`self->` variables can't be declared",
            ),
            (
                "let $a = 1; BEGIN {}",
                "expected a map such as `@name` after `let`, found `$a`",
            ),
            (
                "let @a = tree(1); BEGIN {}",
                "expected `hash`, `lruhash`, `percpuhash` or `percpulruhash`, found `tree`",
            ),
            (
                "let @a = hash(); BEGIN {}",
                "expected how many entries the map holds, found `)`",
            ),
            (
                "let @a = hash(0); BEGIN {}",
                "a map holds from 1 to 16777216 entries",
            ),
            (
                "let @a = hash(16777217); BEGIN {}",
                "a map holds from 1 to 16777216 entries",
            ),
            (
                "let @a = hash(1) BEGIN {}",
                "expected `;` to end the declaration, found `BEGIN`",
            ),
        ] {
            assert_eq!(parse_err(text).message, message, "{text}");
        }
    }

    #[test]
    fn parses_loops_through_maps() {
        assert_eq!(
            parse_ok(
                "END { for ($comm, $n) in @calls { print(@x); break; } for ($k, $v) in @ {} }"
            ),
            "(probe [END] (for $comm $n @calls [(print @x) break]) (for $k $v @ []))"
        );
        for (text, message) in [
            (
                "END { for () in @a {} }",
                "expected a variable for part of the key or for the value, found `)`",
            ),
            (
                "END { for ($k $v) in @a {} }",
                "expected `,` or `)`, found `$v`",
            ),
            (
                "END { for ($k, $v) of @a {} }",
                "expected `in`, as in `for ($key, $value) in @map`, found `of`",
            ),
            (
                "END { for ($k, $v) in x {} }",
                "expected a map such as `@name`, found `x`",
            ),
            (
                "END { for ($k, $v) in @a[1] {} }",
                "expected `{` to start the loop's body, found `[`",
            ),
        ] {
            assert_eq!(parse_err(text).message, message, "{text}");
        }
    }

    #[test]
    fn expands_macros() {
        for (macros, body, expanded) in [
            // Parameters can be variables, expressions and maps.
            (
                "macro m($x, e, @m) { $x += e; @m[e] = $x; }",
                "$a = 1; m($a, pid + 1, @n);",
                "(Assign $a 1) (Add $a (+ pid 1)) (Assign @n[(+ pid 1)] $a)",
            ),
            // Each use has its own variables.
            (
                "macro m(e) { $t = e; $t * $t }",
                "$t = 1; $u = m($t) + m(2);",
                "(Assign $t 1) (Assign $t#1 $t) (Assign $t#2 2) (Assign $u (+ (* $t#1 $t#1) (* $t#2 $t#2)))",
            ),
            // Macros can use the ones declared before them, and use their
            // values.
            (
                "macro a(e) { $v = e; $v }\nmacro b(e) { $v = a(e); a($v) }",
                "@ = b(5);",
                "(Assign $v#3 5) (Assign $v#4 $v#3) (Assign $v#5 $v#4) (Assign @ $v#5)",
            ),
            // The value of a macro that is used as a statement is dropped,
            // unless it is a call.
            (
                "macro m($x) { $x += 1; $x }",
                "$a = 1; m($a);",
                "(Assign $a 1) (Add $a 1)",
            ),
            (
                "macro m(e) { printf(\"%d\", e) }",
                "m(3); m(4)",
                "(printf \"%d\" 3) (printf \"%d\" 4)",
            ),
            // The statements of a macro go before the statement that uses it,
            // inside the same block.
            (
                "macro m() { $v = pid; $v }",
                "if (pid) { @ = 1; } else if (m()) { @ = m(); }",
                "(if pid [(Assign @ 1)] [(Assign $v#1 pid) (if $v#1 [(Assign $v#2 pid) (Assign @ $v#2)])])",
            ),
            // A macro that only has a value can be used anywhere.
            (
                "macro half(e) { e / 2 }",
                "@ = pid && half(uid);",
                "(Assign @ (&& pid (/ uid 2)))",
            ),
            (
                "macro m(@m) { for ($k, $v) in @m { if ($v) { break; } delete(@m[$k]); } }",
                "m(@x);",
                "(for $k#1 $v#2 @x [(if $v#2 [break]) (delete @x[$k#1])])",
            ),
            (
                "macro m(e) { e.fd + $1 }",
                "@ = m(args);",
                "(Assign @ (+ (. args fd) $1))",
            ),
        ] {
            assert_eq!(
                parse_ok(&format!("{macros}\nBEGIN {{ {body} }}")),
                format!("(probe [BEGIN] {expanded})"),
                "{macros}\n{body}"
            );
        }
        assert_eq!(
            parse_ok("macro big(e) { e > 10 }\nfilter f = big(pid)\nk:a /f && big(uid)/ { }"),
            parse_ok("k:a /pid > 10 && uid > 10/ { }")
        );
    }

    #[test]
    fn refuses_macros_that_dont_fit() {
        for (text, message) in [
            (
                "macro m($x) { $x = 1; } BEGIN { m(1); }",
                "`m`'s `$x` takes a variable such as `$x`",
            ),
            (
                "macro m(@x) { @x = 1; } BEGIN { m(@y[1]); }",
                "`m`'s `@x` takes a map such as `@name`, without a key",
            ),
            (
                "macro m(a, b) { a } BEGIN { m(1); }",
                "`m(a, b)` takes 2 arguments, not 1",
            ),
            ("macro m(a, a) { a }", "`m` already has a parameter `a`"),
            (
                "macro m(pid) { pid }",
                "`pid` already means something, so a parameter can't be called that",
            ),
            ("macro m($1) { 1 }", "expected a parameter, found `$1`"),
            (
                "macro m() { 1 }\nfilter m = pid",
                "`m` is already the name of a probe group, filter, macro or pair",
            ),
            (
                "macro count() { 1 }",
                "`count` is part of the language, so a macro can't be called that",
            ),
            ("macro m(e) { m(e) }", "macro `m` can't use itself"),
            (
                "macro m() { return; }",
                "a macro can't `return` from the block that uses it",
            ),
            (
                "macro m() { break; } BEGIN { for $i in 0..3 { m(); } }",
                "`break` leaves a `for` loop, but this isn't in one",
            ),
            (
                "macro m() { @ = 1; } BEGIN { @x = m(); }",
                "macro `m` gives no value",
            ),
            (
                "macro m() { 1 } BEGIN { @x = m; }",
                "`m` is a macro, used as `m(...)`",
            ),
            (
                "macro m() { $v = 1; $v } BEGIN { @ = pid && m(); }",
                "macro `m` does more than give a value, so it can't be used here",
            ),
            (
                "macro m() { $v = 1; $v } BEGIN { @ = pid ? m() : 1; }",
                "macro `m` does more than give a value, so it can't be used here",
            ),
            (
                "macro m() { $v = 1; $v } k:a /m()/ { }",
                "macro `m` does more than give a value, so it can't be used here",
            ),
        ] {
            assert_eq!(parse_err(text).message, message, "{text}");
        }
    }

    // As with filters, a few macros could expand to any amount of code. Their
    // arguments multiply too.
    #[test]
    fn caps_how_much_macros_expand() {
        let mut text = "macro m0(e) { @ = e; }\n".to_string();
        for i in 1..40 {
            text.push_str(&format!("macro m{i}(e) {{ m{0}(e); m{0}(e); }}\n", i - 1));
        }
        text.push_str("BEGIN { m39(1); }");
        assert_eq!(parse_err(&text).code, Code::ExpressionTooComplex);

        let uses = "d(".repeat(30) + "1" + &")".repeat(30);
        let text = format!("macro d(e) {{ e + e }} BEGIN {{ @ = {uses}; }}");
        assert_eq!(parse_err(&text).code, Code::ExpressionTooComplex);

        let mut text = "macro m0(e) { e + 1 }\n".to_string();
        for i in 1..200 {
            text.push_str(&format!("macro m{i}(e) {{ m{}(e + 1) }}\n", i - 1));
        }
        assert_eq!(parse_err(&text).code, Code::NestingTooDeep);

        let mut text = "macro m0() { @ = 1; }\n".to_string();
        for i in 1..70 {
            text.push_str(&format!("macro m{i}() {{ if (1) {{ m{}(); }} }}\n", i - 1));
        }
        assert_eq!(parse_err(&text).code, Code::NestingTooDeep);
    }

    #[test]
    fn reads_imported_files_in_place() {
        let mut source = Source::new(
            "main.scry",
            "k:first { }\nimport \"a.scry\";\nk:last /busy/ { tidy(@m); }",
        )
        .unwrap();
        assert_eq!(
            next_import(&source),
            Some(("a.scry".to_string(), Span::new(19, 27)))
        );
        assert_eq!(parse(&source).unwrap_err().code, Code::ImportFailed);
        source
            .add_file(
                "a.scry",
                "import \"b.scry\";\nfilter busy = big(pid)\nk:second { tidy(@m); }",
            )
            .unwrap();
        assert_eq!(
            next_import(&source),
            Some(("b.scry".to_string(), Span::in_file(1, 7, 15)))
        );
        source
            .add_file(
                "b.scry",
                "macro big(e) { e > 9 }\nmacro tidy(@m) { clear(@m); }\nlet @m = hash(5);",
            )
            .unwrap();
        assert_eq!(next_import(&source), None);
        let script = parse(&source).unwrap();
        assert_eq!(
            sexpr(&script),
            sexpr(
                &parse(
                    &Source::new(
                        "-e",
                        "let @m = hash(5); k:first { } k:second { clear(@m); } k:last /pid > 9/ { clear(@m); }"
                    )
                    .unwrap()
                )
                .unwrap()
            )
        );
        let files: Vec<u16> = script.probes.iter().map(|b| b.span.file).collect();
        assert_eq!(files, [0, 1, 0]);
        assert!(script.probes.is_sorted_by_key(|b| b.order));

        // An error includes the name of the file it is in, and any other place
        // that it refers to.
        let mut source = Source::new("main.scry", "import \"a.scry\";\nfilter f = 1").unwrap();
        source.add_file("a.scry", "\nfilter f = 2").unwrap();
        let err = parse(&source).unwrap_err();
        assert_eq!(source.file_name(err.span), "main.scry");
        assert_eq!(err.notes, ["it is declared on line 2 of a.scry"]);
        let mut source = Source::new("main.scry", "import \"a.scry\";").unwrap();
        source.add_file("a.scry", "\nk:x { nope").unwrap();
        let shown = parse(&source).unwrap_err().render(&source);
        assert!(shown.contains("--> a.scry:2:11"), "{shown}");

        for (text, message) in [
            (
                "import a.scry;",
                "expected the file to import, in quotes, found `a`",
            ),
            (
                "import \"a.scry\" k:x { }",
                "expected `;` to end the import, found `k`",
            ),
        ] {
            assert_eq!(parse_err(text).message, message, "{text}");
        }
    }

    mod props {
        use proptest::prelude::*;

        use super::*;

        // Generates scripts made of the language's own tokens in any order.
        // These get further into the parser than random text does.
        fn token_soup() -> impl Strategy<Value = String> {
            prop::collection::vec(token(), 0..40).prop_map(|tokens| tokens.join(" "))
        }

        // Generates one of the language's tokens, or something similar to one.
        fn token() -> impl Strategy<Value = &'static str> {
            prop::sample::select(vec![
                "BEGIN",
                "END",
                "tracepoint:a:b",
                "k:vfs_read",
                "kprobe:vfs_read",
                "uprobe:/bin/sh:main",
                "pair",
                "let",
                "macro",
                "import",
                "import \"a.scry\";",
                "macro m($x, e, @m) {",
                "macro v() { 1 }",
                "m($x, 1, @m)",
                "v()",
                "hash",
                "percpulruhash",
                "with",
                "->",
                "if",
                "else",
                "while",
                "for",
                "break",
                "continue",
                "return",
                "unroll",
                "{",
                "}",
                "(",
                ")",
                "[",
                "]",
                ",",
                ";",
                ":",
                "?",
                ".",
                "..",
                "/",
                "*",
                "+",
                "-",
                "%",
                "!",
                "~",
                "&",
                "|",
                "^",
                "<<",
                ">>",
                "&&",
                "||",
                "==",
                "!=",
                "<",
                "<=",
                ">",
                ">=",
                "=",
                "+=",
                "<<=",
                "|=",
                "++",
                "--",
                "@",
                "@m",
                "$x",
                "args",
                "pid",
                "comm",
                "count()",
                "0",
                "0x",
                "99999999999999999999",
                "\"s\"",
                "\"\\x",
                "\"",
                "//c\n",
                "/*",
                "*/",
                "struct",
                "self->t",
                "\n",
                " ",
                "\u{feff}",
                "é",
            ])
        }

        // Generates one of the examples, or a script from the generator used
        // by the codegen tests.
        fn valid_script() -> impl Strategy<Value = String> {
            let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples");
            let examples: Vec<String> = ["", "tools"]
                .iter()
                .filter_map(|sub| std::fs::read_dir(dir.join(sub)).ok())
                .flatten()
                .filter_map(|entry| {
                    let path = entry.ok()?.path();
                    let scry = path.extension().is_some_and(|e| e == "scry");
                    scry.then(|| std::fs::read_to_string(path).ok())?
                })
                .collect();
            let generated = crate::codegen::strategies::script(&crate::codegen::strategies::FAKE);
            if examples.is_empty() {
                return generated.boxed();
            }
            prop_oneof![prop::sample::select(examples), generated].boxed()
        }

        // A change to a script: deleting part of it, replacing part of it with
        // a token, or repeating part of it many times, which makes deep or
        // long structures out of real ones.
        #[derive(Debug, Clone)]
        enum Mutation {
            Delete(prop::sample::Index, usize),
            Replace(prop::sample::Index, usize, &'static str),
            Repeat(prop::sample::Index, usize, usize),
            Swap(prop::sample::Index, prop::sample::Index),
        }

        // Words that can replace each other without breaking the syntax.
        // Swapping them changes the meaning of a script.
        const SWAPS: &[&[&str]] = &[
            &[
                "+", "-", "*", "/", "%", "&", "|", "^", "<<", ">>", "==", "!=", "<", "<=", ">",
                ">=", "&&", "||",
            ],
            &[
                "0",
                "1",
                "2",
                "7",
                "64",
                "255",
                "256",
                "4096",
                "65536",
                "0x7fffffffffffffff",
                "18446744073709551615",
            ],
            &[
                "pid", "tid", "comm", "nsecs", "cpu", "uid", "curtask", "retval", "args", "ppid",
                "func", "probe", "kstack", "ustack", "elapsed", "cgroup",
            ],
            &["$x", "$y", "$i", "$j", "$new"],
            &["@m", "@n", "@v", "@s", "@h", "@new", "@"],
            &[
                "count", "sum", "avg", "min", "max", "hist", "lhist", "str", "printf", "print",
            ],
        ];

        // Replaces the first word in `piece` with another one of its kind.
        fn swap(piece: &str, choice: prop::sample::Index) -> String {
            let word_char = |c: char| c.is_ascii_alphanumeric() || "_$@".contains(c);
            let op_char = |c: char| "+-*/%&|^<>=!".contains(c);
            let start = piece.find(|c: char| word_char(c) || op_char(c));
            let Some(start) = start else {
                return piece.to_string();
            };
            let ops = op_char(piece[start..].chars().next().unwrap());
            let len = piece[start..]
                .find(|c: char| if ops { !op_char(c) } else { !word_char(c) })
                .unwrap_or(piece.len() - start);
            let word = &piece[start..start + len];
            let Some(kind) = SWAPS
                .iter()
                .find(|kind| kind.contains(&word) || (word.starts_with('@') && kind[0] == "@m"))
            else {
                return piece.to_string();
            };
            let new = kind[choice.index(kind.len())];
            format!("{}{new}{}", &piece[..start], &piece[start + len..])
        }

        fn mutation() -> impl Strategy<Value = Mutation> {
            let at = any::<prop::sample::Index>();
            prop_oneof![
                1 => (at.clone(), 1..4usize).prop_map(|(at, len)| Mutation::Delete(at, len)),
                1 => (at.clone(), 0..3usize, token())
                    .prop_map(|(at, len, token)| Mutation::Replace(at, len, token)),
                1 => (at.clone(), 1..8usize, 2..200usize)
                    .prop_map(|(at, len, times)| Mutation::Repeat(at, len, times)),
                3 => (at, any::<prop::sample::Index>())
                    .prop_map(|(at, choice)| Mutation::Swap(at, choice)),
            ]
        }

        // Applies mutations to a script. They work on pieces of the text that
        // end in whitespace, so most tokens stay whole.
        fn mutate(text: &str, mutations: &[Mutation]) -> String {
            let mut pieces: Vec<String> = text
                .split_inclusive(char::is_whitespace)
                .map(String::from)
                .collect();
            for mutation in mutations {
                let (at, len) = match mutation {
                    Mutation::Delete(at, len)
                    | Mutation::Replace(at, len, _)
                    | Mutation::Repeat(at, len, _) => (at.index(pieces.len() + 1), *len),
                    Mutation::Swap(at, choice) => {
                        if !pieces.is_empty() {
                            let at = at.index(pieces.len());
                            pieces[at] = swap(&pieces[at], *choice);
                        }
                        continue;
                    }
                };
                let end = (at + len).min(pieces.len());
                let new: Vec<String> = match mutation {
                    Mutation::Delete(..) | Mutation::Swap(..) => Vec::new(),
                    Mutation::Replace(_, _, token) => vec![format!("{token} ")],
                    Mutation::Repeat(_, _, times) => {
                        let part = &pieces[at..end];
                        (0..*times).flat_map(|_| part.iter().cloned()).collect()
                    }
                };
                pieces.splice(at..end, new);
            }
            pieces.concat()
        }

        // Checks that parsing, checking and compiling either works, or gives
        // an error that can be shown and whose span is in the script. This
        // runs on the stack that scry uses for scripts.
        fn assert_sound(text: &str) -> Result<(), TestCaseError> {
            crate::syntax::on_script_stack(|| assert_sound_here(text)).unwrap()
        }

        fn assert_sound_here(text: &str) -> Result<(), TestCaseError> {
            use crate::codegen::lower::{DEFAULT_MAP_ENTRIES, Options, compile};
            use crate::types::{check, target::FakeKernel};

            let source = Source::new("-e", text).unwrap();
            let result = parse(&source)
                .and_then(|script| check(&source, &script, &FakeKernel { bpf_loop: true }))
                .and_then(|checked| compile(&checked.script, &Options::new(DEFAULT_MAP_ENTRIES)));
            if let Err(diagnostic) = result {
                prop_assert!(diagnostic.span.start <= diagnostic.span.end);
                prop_assert!(
                    diagnostic.span.end as usize <= text.len(),
                    "{:?}",
                    diagnostic
                );
                diagnostic.render(&source);
            }
            Ok(())
        }

        proptest! {
            #[test]
            fn parses_token_soup_or_says_why(text in token_soup()) {
                assert_sound(&text)?;
            }

            #[test]
            fn parses_any_text_or_says_why(text in any::<String>()) {
                assert_sound(&text)?;
            }

            // Damaged versions of valid scripts, which get the furthest into
            // the checker and codegen. Each one must also be quick, so that no
            // script can make scry hang.
            #[test]
            fn checks_damaged_scripts_or_says_why(
                text in valid_script(),
                mutations in prop::collection::vec(mutation(), 1..4),
            ) {
                let text = mutate(&text, &mutations);
                let start = std::time::Instant::now();
                assert_sound(&text)?;
                prop_assert!(
                    start.elapsed() < std::time::Duration::from_secs(5),
                    "took {:?}",
                    start.elapsed()
                );
            }
        }
    }
}
