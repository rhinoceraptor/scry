//! Evaluating expressions in userspace, for `BEGIN`, `END` and `interval`
//! blocks, with the results the kernel code would give.

use std::borrow::Cow;

use super::*;

/// Evaluates an integer expression in userspace, with the same results as
/// the code `codegen` generates for it: 64-bit wrapping arithmetic, division
/// by zero giving 0, `%` by zero giving the dividend, and shift counts taken
/// modulo 64.
///
/// It is for `BEGIN` and `END` blocks, where the type checker rules out
/// builtins, so it panics on one. `vars` holds the values of scratch
/// variables, by id. Strings are compared with [`evaluate_str`].
pub fn evaluate(expr: &TypedExpr, vars: &[Value]) -> u64 {
    match &expr.kind {
        TypedExprKind::Avenrun(_) => panic!("the runtime takes a snapshot before evaluating"),
        TypedExprKind::MapLen { .. } => panic!("the runtime puts in len() before evaluating"),
        TypedExprKind::Cond {
            cond,
            then,
            otherwise,
        } => {
            if evaluate(cond, vars) != 0 {
                evaluate(then, vars)
            } else {
                evaluate(otherwise, vars)
            }
        }
        TypedExprKind::Int(value) => *value,
        TypedExprKind::Var(var) => int_value(&vars[*var]),
        TypedExprKind::Element { tuple, index } => match element(tuple, *index, vars) {
            Element::Held(value) => int_value(value),
            Element::Written(item) => evaluate(item, vars),
        },
        TypedExprKind::Str(_) => panic!("a string isn't an integer"),
        TypedExprKind::Tuple(_) => panic!("a tuple isn't an integer"),
        TypedExprKind::Builtin(_)
        | TypedExprKind::ReadPrefix { .. }
        | TypedExprKind::ReadBytes(_)
        | TypedExprKind::MapRead { .. }
        | TypedExprKind::HasKey { .. }
        | TypedExprKind::MapStat { .. }
        | TypedExprKind::OpenStart { .. }
        | TypedExprKind::Arg { .. }
        | TypedExprKind::Load { .. }
        | TypedExprKind::Context
        | TypedExprKind::CharArrayArg { .. }
        | TypedExprKind::DataLocArg { .. }
        | TypedExprKind::Join { .. }
        | TypedExprKind::StrConcat { .. }
        | TypedExprKind::Path { .. }
        | TypedExprKind::SocketCookie { .. }
        | TypedExprKind::ReadStr { .. } => {
            panic!(
                "{:?} describes an event, so it can't be evaluated in userspace",
                expr.kind
            )
        }
        TypedExprKind::Unary { op, operand } => {
            let value = evaluate(operand, vars);
            match op {
                UnaryOp::Neg => value.wrapping_neg(),
                UnaryOp::BitNot => !value,
                UnaryOp::Not => u64::from(value == 0),
            }
        }
        TypedExprKind::Swap { operand, width } => {
            let value = evaluate(operand, vars);
            value.swap_bytes() >> (64 - 8 * width)
        }
        TypedExprKind::StrNcmp { lhs, rhs, len } => {
            let prefix = |bytes: &[u8]| {
                let mut bytes = bytes[..bytes.len().min(*len)].to_vec();
                // Shorter strings are padded with NULs, as in the kernel.
                bytes.resize(*len, 0);
                bytes
            };
            u64::from(prefix(&evaluate_str(lhs, vars)) != prefix(&evaluate_str(rhs, vars)))
        }
        TypedExprKind::StrLen(string) => evaluate_str(string, vars).len() as u64,
        TypedExprKind::StrSearch {
            haystack,
            needle,
            index,
        } => {
            let (haystack, needle) = (evaluate_str(haystack, vars), evaluate_str(needle, vars));
            let found = match needle.len() {
                0 => Some(0),
                len => haystack.windows(len).position(|part| part == &*needle),
            };
            match (index, found) {
                (true, Some(at)) => at as u64,
                (true, None) => -1i64 as u64,
                (false, found) => u64::from(found.is_some()),
            }
        }
        TypedExprKind::Binary { op, lhs, rhs } => {
            // `&&` and `||` skip the right side when the left decides.
            match op {
                BinaryOp::And => {
                    return u64::from(evaluate(lhs, vars) != 0 && evaluate(rhs, vars) != 0);
                }
                BinaryOp::Or => {
                    return u64::from(evaluate(lhs, vars) != 0 || evaluate(rhs, vars) != 0);
                }
                BinaryOp::Eq | BinaryOp::Ne if !lhs.ty.is_int() => {
                    let equal = evaluate_str(lhs, vars) == evaluate_str(rhs, vars);
                    return u64::from(equal == (*op == BinaryOp::Eq));
                }
                _ => {}
            }
            let (a, b) = (evaluate(lhs, vars), evaluate(rhs, vars));
            let signed = operation_is_signed(*op, lhs.ty, rhs.ty);
            let (sa, sb) = (a as i64, b as i64);
            let compare = |unsigned: bool, signed_result: bool| {
                u64::from(if signed { signed_result } else { unsigned })
            };
            match op {
                BinaryOp::Add => a.wrapping_add(b),
                BinaryOp::Sub => a.wrapping_sub(b),
                BinaryOp::Mul => a.wrapping_mul(b),
                BinaryOp::Div if b == 0 => 0,
                BinaryOp::Div if signed => sa.wrapping_div(sb) as u64,
                BinaryOp::Div => a / b,
                BinaryOp::Mod if b == 0 => a,
                BinaryOp::Mod if signed => sa.wrapping_rem(sb) as u64,
                BinaryOp::Mod => a % b,
                BinaryOp::Shl => a.wrapping_shl(b as u32),
                BinaryOp::Shr if signed => sa.wrapping_shr(b as u32) as u64,
                BinaryOp::Shr => a.wrapping_shr(b as u32),
                BinaryOp::BitAnd => a & b,
                BinaryOp::BitOr => a | b,
                BinaryOp::BitXor => a ^ b,
                BinaryOp::Eq => u64::from(a == b),
                BinaryOp::Ne => u64::from(a != b),
                BinaryOp::Lt => compare(a < b, sa < sb),
                BinaryOp::Le => compare(a <= b, sa <= sb),
                BinaryOp::Gt => compare(a > b, sa > sb),
                BinaryOp::Ge => compare(a >= b, sa >= sb),
                BinaryOp::And | BinaryOp::Or => unreachable!("handled above"),
            }
        }
    }
}

/// Evaluates a string expression in userspace: a literal, a variable
/// holding one, or strings joined.
pub fn evaluate_str<'a>(expr: &'a TypedExpr, vars: &'a [Value]) -> Cow<'a, [u8]> {
    match &expr.kind {
        TypedExprKind::Str(bytes) => Cow::Borrowed(bytes),
        TypedExprKind::StrConcat { lhs, rhs } => {
            Cow::Owned([evaluate_str(lhs, vars), evaluate_str(rhs, vars)].concat())
        }
        TypedExprKind::Cond {
            cond,
            then,
            otherwise,
        } => {
            if evaluate(cond, vars) != 0 {
                evaluate_str(then, vars)
            } else {
                evaluate_str(otherwise, vars)
            }
        }
        TypedExprKind::Var(var) => match &vars[*var] {
            Value::Str(bytes) => Cow::Borrowed(bytes),
            other => panic!("variable {var} holds {other:?}, not a string"),
        },
        TypedExprKind::Element { tuple, index } => match element(tuple, *index, vars) {
            Element::Held(Value::Str(bytes)) => Cow::Borrowed(bytes),
            Element::Held(other) => panic!("element {index} is {other:?}, not a string"),
            Element::Written(item) => evaluate_str(item, vars),
        },
        other => panic!("{other:?} can't be evaluated as a string in userspace"),
    }
}

fn int_value(value: &Value) -> u64 {
    match value {
        Value::Int(n) => *n as u64,
        Value::Uint(n) => *n,
        other => panic!("{other:?} isn't an integer"),
    }
}

// An element of a tuple in userspace: a value a variable holds, or an
// expression in a tuple written out, as the runtime writes out a tuple it
// read from a map.
enum Element<'a> {
    Held(&'a Value),
    Written(&'a TypedExpr),
}

fn element<'a>(tuple: &'a TypedExpr, index: usize, vars: &'a [Value]) -> Element<'a> {
    match &tuple.kind {
        TypedExprKind::Var(var) => match &vars[*var] {
            Value::Tuple(items) => Element::Held(&items[index]),
            other => panic!("variable {var} holds {other:?}, not a tuple"),
        },
        TypedExprKind::Tuple(items) => Element::Written(&items[index]),
        other => panic!("{other:?} can't be evaluated as a tuple in userspace"),
    }
}
