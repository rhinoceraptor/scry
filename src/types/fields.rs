//! The arguments and return values of functions, raw tracepoints and USDT
//! probes, as fields.

use super::*;

// The most argument slots that a trampoline passes to a program.
const MAX_TRAMPOLINE_SLOTS: u32 = 12;

/// The arguments and return value of a kernel function for a certain kind of
/// probe, or the reason why the probe can't read them.
pub type FunctionFields = (Result<Vec<Field>, String>, Result<Field, String>);

/// Returns what a `kind` probe can read of `function`, whose signature is
/// `sig`.
pub fn function_fields(
    btf: &crate::btf::Btf,
    function: &str,
    sig: &crate::btf::Signature,
    kind: FunctionProbe,
) -> FunctionFields {
    let named = |index: usize, name: &str| {
        if name.is_empty() {
            format!("arg{index}")
        } else {
            name.to_string()
        }
    };
    let unsupported = |name: String, ty, what| Field {
        name,
        c_type: btf.describe(ty),
        offset: 0,
        kind: FieldKind::Unsupported(what),
        btf_type: Some(ty),
        source: FieldSource::Context,
    };
    // A trampoline passes an array of 8-byte slots. Each argument takes one or
    // more, and the return value comes last.
    let mut slot = 0;
    let mut trampoline_fields = Vec::new();
    for (index, (name, ty)) in sig.params.iter().enumerate() {
        let slots = btf.size(*ty).unwrap_or(8).div_ceil(8).max(1);
        let name = named(index, name);
        trampoline_fields.push(if slot + slots > MAX_TRAMPOLINE_SLOTS {
            unsupported(name, *ty, "arguments past the twelfth slot")
        } else {
            Field {
                source: FieldSource::Slot,
                ..btf_field(btf, name, *ty, 8 * slot)
            }
        });
        slot += slots;
    }
    let returns = |offset: u32, source: FieldSource| {
        if sig.ret == 0 {
            Err(format!("`{function}` returns nothing"))
        } else {
            Ok(Field {
                source,
                ..btf_field(btf, "retval".to_string(), sig.ret, offset)
            })
        }
    };
    let no_retval = || Err("only kretprobe, fexit and uretprobe blocks have `retval`".to_string());
    match kind {
        FunctionProbe::Kprobe => {
            let fields = sig
                .params
                .iter()
                .enumerate()
                .map(|(index, (name, ty))| {
                    let name = named(index, name);
                    match crate::arch::arg_offset(index) {
                        Some(offset) => btf_field(btf, name, *ty, offset),
                        None => unsupported(name, *ty, "arguments passed on the stack"),
                    }
                })
                .collect();
            (Ok(fields), no_retval())
        }
        FunctionProbe::Kretprobe => (
            Err("a kretprobe can't see the arguments, since the registers that held them are reused by then; fexit can".to_string()),
            returns(crate::arch::RETVAL_OFFSET, FieldSource::Context),
        ),
        FunctionProbe::Fentry => (Ok(trampoline_fields), no_retval()),
        FunctionProbe::Fexit => {
            let retval = if slot >= MAX_TRAMPOLINE_SLOTS {
                Err("its arguments fill every slot, so there is no room for the return value".to_string())
            } else {
                returns(8 * slot, FieldSource::Slot)
            };
            (Ok(trampoline_fields), retval)
        }
    }
}

/// Returns the arguments of a raw tracepoint with signature `sig`. As with a
/// trampoline, the program gets each one in 8 bytes.
pub fn raw_tracepoint_fields(btf: &crate::btf::Btf, sig: &crate::btf::Signature) -> Vec<Field> {
    sig.params
        .iter()
        .enumerate()
        .map(|(index, (name, ty))| {
            let name = if name.is_empty() {
                format!("arg{index}")
            } else {
                name.clone()
            };
            Field {
                source: FieldSource::Slot,
                ..btf_field(btf, name, *ty, 8 * index as u32)
            }
        })
        .collect()
}

/// Converts a USDT argument to a field. The note gives its location, its size
/// and whether it is signed.
pub fn usdt_field(index: usize, arg: &crate::usdt::Arg) -> Field {
    use crate::usdt::Location;
    let kind = match (arg.size, arg.signed) {
        // An unsigned 64-bit value may be a pointer, for `str()`.
        (8, false) => FieldKind::Pointer,
        (size, signed) => FieldKind::Int { size, signed },
    };
    let (offset, source, kind) = match arg.location {
        Ok(Location::Register(offset)) => (offset, FieldSource::Context, kind),
        Ok(Location::Memory { base, offset }) => (
            0,
            FieldSource::UserMemory {
                base: Some(base),
                index: None,
                disp: offset,
            },
            kind,
        ),
        Ok(Location::Indexed {
            base,
            index,
            scale,
            offset,
        }) => (
            0,
            FieldSource::UserMemory {
                base,
                index: Some((index, scale)),
                disp: offset,
            },
            kind,
        ),
        Ok(Location::Constant(value)) => (0, FieldSource::Constant(value), kind),
        Err(ref reason) => (
            0,
            FieldSource::Context,
            FieldKind::Unsupported(if reason.contains("isn't in the file's symbols") {
                "USDT operands naming a variable that neither the file's symbols nor its debug symbols have"
            } else {
                "USDT operands of this form"
            }),
        ),
    };
    Field {
        name: format!("arg{index}"),
        c_type: arg.text.clone(),
        offset,
        kind,
        btf_type: None,
        source,
    }
}

/// Returns the arguments and return value of a user function. These are
/// registers without types.
pub fn user_fields(ret: bool) -> FunctionFields {
    let register = |name: String, offset: u32, kind: FieldKind| Field {
        name,
        c_type: "u64, untyped".to_string(),
        offset,
        kind,
        btf_type: None,
        source: FieldSource::Context,
    };
    if ret {
        return (
            Err("a uretprobe can't see the arguments, since the registers that held them are reused by then".to_string()),
            Ok(register("retval".to_string(), crate::arch::RETVAL_OFFSET, FieldKind::Int { size: 8, signed: true })),
        );
    }
    let fields = (0..crate::arch::REGISTER_ARGS)
        .map(|i| {
            let offset = crate::arch::arg_offset(i).expect("a register argument");
            // This can be used as a pointer in `str()`, and is a number
            // everywhere else.
            register(format!("arg{i}"), offset, FieldKind::Pointer)
        })
        .collect();
    (
        Ok(fields),
        Err("only kretprobe, fexit and uretprobe blocks have `retval`".to_string()),
    )
}
