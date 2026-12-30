//! The script's named arguments, which are given as `--NAME=VALUE` after `--`
//! and read with `getopt("NAME", default)`.

use super::*;

/// One `--NAME` or `--NAME=VALUE` argument.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Named {
    name: String,
    /// `None` if only `--NAME` was given.
    value: Option<String>,
}

/// The script's arguments, split into positional and named ones.
#[derive(Debug)]
pub(super) struct Arguments {
    /// The arguments for `$1`, `$2` and so on.
    pub positional: Vec<String>,
    /// The arguments for `getopt()`.
    pub named: Vec<Named>,
}

/// Splits `params` into options, which start with `--`, and the other
/// arguments.
pub(super) fn split(script: &ast::Script, params: &[String]) -> Result<Arguments, Diagnostic> {
    let mut positional = Vec::new();
    let mut named: Vec<Named> = Vec::new();
    for param in params {
        let Some(option) = param.strip_prefix("--") else {
            positional.push(param.clone());
            continue;
        };
        let (name, value) = match option.split_once('=') {
            Some((name, value)) => (name, Some(value.to_string())),
            None => (option, None),
        };
        if named.iter().any(|n| n.name == name) {
            return Err(Diagnostic::new(
                Code::DuplicateName,
                script_start(script),
                format!("the option {} is given twice", shown(name)),
            ));
        }
        named.push(Named {
            name: name.to_string(),
            value,
        });
    }
    Ok(Arguments { positional, named })
}

// Where in the script to report an error about the command line.
fn script_start(script: &ast::Script) -> Span {
    script.probes.first().map_or(Span::new(0, 0), |b| b.span)
}

// Formats `--NAME` for a message. The name can be anything that the user
// typed.
fn shown(name: &str) -> String {
    format!("`--{}`", name.escape_debug())
}

fn is_option_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

impl Checker<'_> {
    // Checks `getopt("NAME", default)`, which is the value of `--NAME=VALUE`,
    // converted to the type of the default, or the default if the option isn't
    // given. `getopt("NAME")` is 1 if `--NAME` is given, and 0 if not. All of
    // these are constants.
    #[inline(never)]
    pub(super) fn getopt(
        &mut self,
        args: &[ast::Expr],
        span: Span,
    ) -> Result<(TypedExprKind, Type), Diagnostic> {
        let (name, default) = match args {
            [name] => (name, None),
            [name, default] => (name, Some(default)),
            _ => {
                return Err(Diagnostic::new(
                    Code::WrongArgCount,
                    span,
                    "`getopt()` takes an option's name and its default, as in `getopt(\"pid\", 0)`",
                ));
            }
        };
        let name = match &name.kind {
            ExprKind::Str(text) if is_option_name(text) => text,
            _ => {
                return Err(Diagnostic::new(
                    Code::TypeMismatch,
                    name.span,
                    "an option's name must be a string literal of letters, digits, `-` and `_`",
                ));
            }
        };
        if !self.options.contains(name) {
            self.options.push(name.clone());
        }
        let named = self.named;
        let given = named.iter().find(|n| n.name == *name);
        let Some(default) = default else {
            let set = match given.map(|n| n.value.as_deref()) {
                None | Some(Some("false" | "0")) => 0,
                Some(None | Some("true" | "1")) => 1,
                Some(Some(other)) => {
                    return Err(Diagnostic::new(
                        Code::TypeMismatch,
                        span,
                        format!("`--{name}` is {other:?}, but it can only be `true` or `false`"),
                    ));
                }
            };
            return Ok((TypedExprKind::Int(set), Type::I64));
        };

        // Check the default even if it isn't used, because the value of the
        // option must have the same type.
        let typed = self.expr(default)?;
        let wants_string = matches!(typed.kind, TypedExprKind::Str(_));
        if !wants_string && !(typed.ty.is_int() && is_constant(&typed)) {
            return Err(Diagnostic::new(
                Code::TypeMismatch,
                default.span,
                "an option's default must be a constant integer or a string literal",
            ));
        }
        let Some(given) = given else {
            return Ok(if wants_string {
                (typed.kind, typed.ty)
            } else {
                (TypedExprKind::Int(evaluate(&typed, &[])), Type::I64)
            });
        };
        let Some(value) = &given.value else {
            return Err(Diagnostic::new(
                Code::MissingArgument,
                span,
                format!("`--{name}` needs a value, as in `--{name}=VALUE`"),
            ));
        };
        if wants_string {
            let typed = self.expr(&ast::Expr {
                kind: ExprKind::Str(value.clone()),
                span,
            })?;
            return Ok((typed.kind, typed.ty));
        }
        let value = match value.as_str() {
            "true" => 1,
            "false" => 0,
            text => parse_int_param(text).ok_or_else(|| {
                Diagnostic::new(
                    Code::TypeMismatch,
                    span,
                    format!("`--{name}` is {text:?}, which isn't an integer"),
                )
                .with_note("its default is an integer, so its value must be one too")
            })?,
        };
        Ok((TypedExprKind::Int(value as u64), Type::I64))
    }

    // Refuses options that the script never asks for. Otherwise, a typo such
    // as `--pdi=5` for a script that selects a process would trace every
    // process.
    pub(super) fn check_options(&self, script: &ast::Script) -> Result<(), Diagnostic> {
        let Some(unknown) = self.named.iter().find(|n| !self.options.contains(&n.name)) else {
            return Ok(());
        };
        let options: Vec<String> = self.options.iter().map(|name| shown(name)).collect();
        Err(Diagnostic::new(
            Code::UnknownName,
            script_start(script),
            format!("the script has no option {}", shown(&unknown.name)),
        )
        .with_note(if options.is_empty() {
            "a script reads its options with `getopt(\"NAME\", DEFAULT)`".to_string()
        } else {
            format!("its options are {}", options.join(", "))
        }))
    }
}
