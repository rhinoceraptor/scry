//! An independent check of the bytecode emitted by codegen, run on every
//! object before it is loaded.
//!
//! It decodes the encoded bytes with its own opcode table, taken from the
//! kernel's instruction-set documentation rather than from `insn`, so that it
//! also catches bugs in `lower`, `ir` and `Insn::encode`. It has its own copy
//! of the helper allowlist for the same reason.
//!
//! It checks these things for every function, which is either a program or a
//! callback of `bpf_loop` or `bpf_for_each_map_elem`:
//!
//! - Every instruction has one of the forms emitted by codegen. The fields
//!   that it doesn't use are zero, as the kernel requires.
//! - Every helper call is on [`ALLOWED_HELPERS`], so nothing that changes the
//!   system can run.
//! - r10, the frame pointer, is never written.
//! - Loads and stores through r10 stay inside the 512-byte stack and are
//!   aligned to their size. The same goes for the pointers into the stack that
//!   codegen builds for helpers, as `rX = r10; rX += off`.
//! - Every jump lands on the start of an instruction in the same function,
//!   control never runs off the end, and every instruction can be reached.
//! - Every jump still fits its 16-bit offset if the kernel grows the
//!   instructions it spans. After verifying a program, the kernel inlines map
//!   lookups and some helpers, guards division by a register, and turns some
//!   context loads into two. Each instruction is counted at the most slots it
//!   may grow to, rounded up generously and assuming that we run as root.
//! - Every map and callback reference exists.
//!
//! It also checks every program together with its callbacks:
//!
//! - They have at most `BPF_COMPLEXITY_LIMIT_INSNS` instructions in total,
//!   which is how the kernel counts them once they are linked.
//! - The program's stack and its deepest callback's stack fit in 512 bytes
//!   together, each rounded up to 32 bytes. Linux 6.8 counts the stack of a
//!   `bpf_loop` callback with its caller's in this way, and refuses a program
//!   over the limit with "combined stack size of 2 calls is N. Too large".
//!
//! Only the kernel's verifier can check the rest: that registers are set
//! before they are read, that pointers are null-checked, that pointers derived
//! from r10 stay inside the stack when they are moved again after codegen
//! built them, and that loops end. Codegen emits backward jumps for counted
//! loops, and the verifier makes sure those are bounded.
//!
//! The stack depth calculated here is the deepest offset named in the
//! bytecode. For the code emitted by codegen, that is also the depth found by
//! the kernel, because helpers only write at or above the pointers passed to
//! them.
//!
//! The bytes are checked as written by `Insn::encode`, before aya or
//! `runtime/trampoline.rs` fill in map fds and callback offsets. Those only
//! change the `src` register and immediate of an `ld_imm64`.

use std::fmt;

use super::Object;
use super::insn::{INSN_SIZE, Insn};
use crate::syntax::span::Span;

/// The kernel's stack limit for one eBPF program, in bytes, callbacks
/// included.
const STACK_SIZE: i64 = 512;

/// The kernel rounds each function's stack up to a multiple of this before
/// adding them together.
const STACK_ROUNDING: i64 = 32;

/// The most instructions the kernel accepts in one program
/// (`BPF_COMPLEXITY_LIMIT_INSNS`).
const MAX_SLOTS: usize = 1_000_000;

/// The frame pointer's register number.
const R10: u8 = 10;

/// `bpf_loop`'s helper number.
const BPF_LOOP: i32 = 181;

/// The helpers that generated code may call, by their number in the kernel
/// UAPI. They only read the traced system, write to our own maps and ring
/// buffer, or call our own callbacks. The one exception is
/// `bpf_get_socket_cookie`, which assigns a cookie to a socket that has none.
///
/// This is a second copy of `BpfHelperFunction`. A test checks that the two
/// agree, so adding a helper means changing both.
pub const ALLOWED_HELPERS: &[(i32, &str)] = &[
    (1, "bpf_map_lookup_elem"),
    (2, "bpf_map_update_elem"),
    (3, "bpf_map_delete_elem"),
    (5, "bpf_ktime_get_ns"),
    (7, "bpf_get_prandom_u32"),
    (8, "bpf_get_smp_processor_id"),
    (14, "bpf_get_current_pid_tgid"),
    (15, "bpf_get_current_uid_gid"),
    (16, "bpf_get_current_comm"),
    (35, "bpf_get_current_task"),
    (42, "bpf_get_numa_node_id"),
    (46, "bpf_get_socket_cookie"),
    (67, "bpf_get_stack"),
    (80, "bpf_get_current_cgroup_id"),
    (112, "bpf_probe_read_user"),
    (113, "bpf_probe_read_kernel"),
    (114, "bpf_probe_read_user_str"),
    (115, "bpf_probe_read_kernel_str"),
    (118, "bpf_jiffies64"),
    (120, "bpf_get_ns_current_pid_tgid"),
    (127, "bpf_seq_write"),
    (130, "bpf_ringbuf_output"),
    (147, "bpf_d_path"),
    (164, "bpf_for_each_map_elem"),
    (181, "bpf_loop"),
];

// Whether helper number `number` is on the allowlist.
fn is_allowed(number: i32) -> bool {
    ALLOWED_HELPERS
        .iter()
        .any(|&(allowed, _)| allowed == number)
}

/// Something in an object that codegen should never emit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    /// The program or callback that contains the instruction.
    pub function: String,
    /// The instruction's slot in that function.
    pub slot: usize,
    /// The script span the instruction came from.
    pub span: Span,
    pub message: String,
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "codegen bug: {} at slot {}: {}",
            self.function, self.slot, self.message
        )
    }
}

impl std::error::Error for Violation {}

/// Checks every program and callback in `object`, as described in the module
/// documentation.
pub fn object(object: &Object) -> Result<(), Violation> {
    let maps = object.maps.len();
    for program in &object.programs {
        let callbacks = program.callbacks.len();
        let main = function(
            &program.name,
            &program.insns,
            &program.spans,
            maps,
            callbacks,
        )?;
        let mut slots = main.slots;
        // The depth and name of the callback with the deepest stack.
        let mut deepest: Option<(i64, String)> = None;
        for (index, callback) in program.callbacks.iter().enumerate() {
            let name = program.callback_name(index);
            // A callback can't pass a callback of its own to a helper.
            let summary = function(&name, &callback.insns, &callback.spans, maps, 0)?;
            slots += summary.slots;
            if deepest
                .as_ref()
                .is_none_or(|(depth, _)| summary.stack > *depth)
            {
                deepest = Some((summary.stack, name));
            }
        }
        let violation = |message: String| Violation {
            function: program.name.clone(),
            slot: 0,
            span: program.spans.first().copied().unwrap_or(Span::new(0, 0)),
            message,
        };
        if slots > MAX_SLOTS {
            return Err(violation(format!(
                "{slots} instructions with its callbacks is over the limit of {MAX_SLOTS}"
            )));
        }
        if let Some((depth, name)) = deepest {
            let combined = rounded(main.stack) + rounded(depth);
            if combined > STACK_SIZE {
                return Err(violation(format!(
                    "its {} bytes of stack and {name}'s {depth} come to {combined} once \
                     rounded, over the limit of {STACK_SIZE}",
                    main.stack
                )));
            }
        }
    }
    Ok(())
}

// A function's stack depth as the kernel counts it towards the program's
// total: at least 1 byte, then rounded up.
fn rounded(depth: i64) -> i64 {
    (depth.max(1) + STACK_ROUNDING - 1) / STACK_ROUNDING * STACK_ROUNDING
}

/// The size of a function that passed its check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Summary {
    /// How many instruction slots it takes.
    pub slots: usize,
    /// How many bytes of stack it uses, which is the deepest offset below r10
    /// that it names.
    pub stack: i64,
}

// Checks the map and callback references of one function, then its encoded
// bytes.
fn function(
    name: &str,
    insns: &[Insn],
    spans: &[Span],
    maps: usize,
    callbacks: usize,
) -> Result<Summary, Violation> {
    let mut bytes = Vec::new();
    // The index in `insns` of the instruction each slot belongs to.
    let mut owners = Vec::new();
    let mut problem = None;
    for (index, insn) in insns.iter().enumerate() {
        let slot = owners.len();
        match *insn {
            Insn::LoadMap { map, .. } if map.0 >= maps => {
                let message = format!("map#{} doesn't exist, out of {maps}", map.0);
                problem.get_or_insert((slot, message));
            }
            Insn::LoadFunc { func, .. } if func >= callbacks => {
                let message = format!("callback#{func} doesn't exist, out of {callbacks}");
                problem.get_or_insert((slot, message));
            }
            _ => {}
        }
        insn.encode(&mut bytes);
        owners.resize(bytes.len() / INSN_SIZE, index);
    }
    let result = match problem {
        Some(problem) => Err(problem),
        None => bytecode(&bytes),
    };
    let (slot, message) = match result {
        Ok(summary) => return Ok(summary),
        Err(error) => error,
    };
    let owner = owners.get(slot).copied();
    let span = owner.and_then(|i| spans.get(i)).copied();
    let message = match owner.and_then(|i| insns.get(i)) {
        Some(insn) => format!("{message}, in `{insn}`"),
        None => message,
    };
    Err(Violation {
        function: name.to_string(),
        slot,
        span: span.unwrap_or(Span::new(0, 0)),
        message,
    })
}

/// One 8-byte instruction slot, split into its fields.
#[derive(Debug, Clone, Copy)]
struct Slot {
    code: u8,
    dst: u8,
    src: u8,
    off: i16,
    imm: i32,
}

impl Slot {
    fn new(bytes: &[u8; INSN_SIZE]) -> Slot {
        Slot {
            code: bytes[0],
            dst: bytes[1] & 0x0f,
            src: bytes[1] >> 4,
            off: i16::from_le_bytes([bytes[2], bytes[3]]),
            imm: i32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        }
    }
}

/// Where execution continues after an instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flow {
    /// On to the next instruction.
    Next,
    /// Always `off` slots past the next instruction.
    Jump(i16),
    /// To the next instruction, or `off` slots past it.
    Branch(i16),
    /// Nowhere: the function returns.
    Exit,
}

/// Checks the encoded bytes of one function and returns its size. The error
/// has the slot of the first bad instruction and what is wrong with it.
pub fn bytecode(bytes: &[u8]) -> Result<Summary, (usize, String)> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(INSN_SIZE) {
        let message = format!("{} bytes isn't a whole number of instructions", bytes.len());
        return Err((0, message));
    }
    let slots: Vec<Slot> = bytes.as_chunks().0.iter().map(Slot::new).collect();
    if slots.len() > MAX_SLOTS {
        let message = format!(
            "{} instructions is over the limit of {MAX_SLOTS}",
            slots.len()
        );
        return Err((0, message));
    }

    // Decode every instruction. Note where each one starts, where execution
    // can continue after it, and the deepest stack offset named by any of
    // them.
    let mut flows = vec![None; slots.len()];
    // Where each instruction starts if the kernel grows all the ones before
    // it.
    let mut patched_starts = vec![0; slots.len()];
    let mut patched = 0;
    let mut stack_depth = 0;
    let mut slot = 0;
    let mut previous: Option<Slot> = None;
    while slot < slots.len() {
        let insn = slots[slot];
        let decoded = decode(insn, slots.get(slot + 1).copied()).map_err(|m| (slot, m))?;
        let mut offset = decoded.stack;
        // `rX = r10; rX += off` makes a pointer into the stack for a helper.
        if let Some(mov) = previous
            && mov.code == 0xbf
            && mov.src == R10
            && insn.code == 0x07
            && insn.dst == mov.dst
        {
            let off = i64::from(insn.imm);
            if !(-STACK_SIZE..0).contains(&off) {
                let message = format!("points r{} at r10{off:+}, outside the stack", insn.dst);
                return Err((slot, message));
            }
            offset = Some(off);
        }
        if let Some(offset) = offset {
            stack_depth = stack_depth.max(-offset);
        }
        flows[slot] = Some(decoded.flow);
        patched_starts[slot] = patched;
        patched += decoded.most_patched;
        previous = Some(insn);
        slot += decoded.width;
    }

    // The slots that execution can reach directly from `slot`. Each is checked
    // to be the start of an instruction.
    let successors = |slot: usize| -> Result<Vec<usize>, (usize, String)> {
        let flow = flows[slot].expect("only starts are followed");
        let width = if slot + 1 < flows.len() && flows[slot + 1].is_none() {
            2
        } else {
            1
        };
        let mut next = Vec::new();
        if matches!(flow, Flow::Next | Flow::Branch(_)) {
            if slot + width >= flows.len() {
                return Err((slot, "runs off the end of the function".to_string()));
            }
            next.push(slot + width);
        }
        if let Flow::Jump(off) | Flow::Branch(off) = flow {
            let target = slot as i64 + 1 + i64::from(off);
            let start = usize::try_from(target)
                .ok()
                .filter(|&t| t < flows.len() && flows[t].is_some());
            let Some(target) = start else {
                let message = format!("jumps to slot {target}, not the start of an instruction");
                return Err((slot, message));
            };
            // The jump itself never grows.
            let patched_off = patched_starts[target] as i64 - (patched_starts[slot] as i64 + 1);
            if i16::try_from(patched_off).is_err() {
                let message = format!(
                    "jumps {patched_off} instructions once the kernel may have grown them, \
                     past the 16-bit offset"
                );
                return Err((slot, message));
            }
            next.push(target);
        }
        Ok(next)
    };

    // Follow every path from the entry point. The kernel refuses programs with
    // unreachable instructions.
    let mut reached = vec![false; slots.len()];
    let mut stack = vec![0];
    reached[0] = true;
    while let Some(slot) = stack.pop() {
        for next in successors(slot)? {
            if !reached[next] {
                reached[next] = true;
                stack.push(next);
            }
        }
    }
    if let Some(slot) = (0..slots.len()).find(|&s| flows[s].is_some() && !reached[s]) {
        return Err((slot, "can't be reached".to_string()));
    }
    Ok(Summary {
        slots: slots.len(),
        stack: stack_depth,
    })
}

/// One decoded instruction.
struct Decoded {
    /// How many slots it takes.
    width: usize,
    /// Where control goes after it.
    flow: Flow,
    /// The offset from r10 that it loads or stores at, if it accesses the
    /// stack.
    stack: Option<i64>,
    /// The most slots that the kernel may rewrite it into.
    most_patched: usize,
}

// Decodes the instruction in `insn`. `next` is the slot after it, which holds
// the second half of a two-slot instruction.
fn decode(insn: Slot, next: Option<Slot>) -> Result<Decoded, String> {
    let done = |width, flow| {
        Ok(Decoded {
            width,
            flow,
            stack: None,
            most_patched: width,
        })
    };
    let Slot {
        code,
        dst,
        src,
        off,
        imm,
    } = insn;
    if dst > R10 || src > R10 {
        return Err(format!("names register r{}", dst.max(src)));
    }
    let unknown = || format!("opcode {code:#04x} isn't one codegen emits");
    // The fields an instruction doesn't use must be zero.
    let unused = |field: &str, value: i64| {
        if value == 0 {
            Ok(())
        } else {
            Err(format!("sets the unused `{field}` field to {value}"))
        }
    };
    let writes = |reg: u8| {
        if reg == R10 {
            Err("writes r10, the read-only frame pointer".to_string())
        } else {
            Ok(())
        }
    };
    // The width of a load or store, if its mode is a plain memory access.
    let memory = || match code & 0xe0 {
        0x60 => Ok(match code & 0x18 {
            0x00 => 4,
            0x08 => 2,
            0x10 => 1,
            _ => 8,
        }),
        _ => Err(unknown()),
    };
    match code & 0x07 {
        // BPF_LD: only `ld_imm64`, which takes two slots.
        0x00 => {
            if code != 0x18 {
                return Err(unknown());
            }
            unused("src", src.into())?;
            unused("off", off.into())?;
            let Some(next) = next else {
                return Err("an ld_imm64 is missing its second slot".to_string());
            };
            if next.code != 0 || next.dst != 0 || next.src != 0 || next.off != 0 {
                return Err("an ld_imm64's second slot holds more than an immediate".to_string());
            }
            writes(dst)?;
            done(2, Flow::Next)
        }
        // BPF_LDX
        0x01 => {
            let width = memory()?;
            unused("imm", imm.into())?;
            writes(dst)?;
            let stack = (src == R10).then(|| self::stack(off, width)).transpose()?;
            // A `perf_event` context load can become two.
            Ok(Decoded {
                width: 1,
                flow: Flow::Next,
                stack,
                most_patched: 2,
            })
        }
        // BPF_ST and BPF_STX
        0x02 | 0x03 => {
            let width = memory()?;
            if code & 0x07 == 0x02 {
                unused("src", src.into())?;
            } else {
                unused("imm", imm.into())?;
            }
            let stack = (dst == R10).then(|| self::stack(off, width)).transpose()?;
            Ok(Decoded {
                width: 1,
                flow: Flow::Next,
                stack,
                most_patched: 1,
            })
        }
        // BPF_JMP
        0x05 => match code {
            // BPF_JA
            0x05 => {
                unused("dst", dst.into())?;
                unused("src", src.into())?;
                unused("imm", imm.into())?;
                done(1, Flow::Jump(off))
            }
            // BPF_CALL
            0x85 => {
                unused("dst", dst.into())?;
                // A non-zero `src` would make this a call to a BPF function
                // or a kfunc, not to a helper.
                unused("src", src.into())?;
                unused("off", off.into())?;
                if !is_allowed(imm) {
                    return Err(format!("calls helper {imm}, which isn't on the allowlist"));
                }
                // The kernel may inline the helper: a map lookup takes about
                // 8 slots, and all of `bpf_loop` about 18.
                let most_patched = if imm == BPF_LOOP { 32 } else { 16 };
                Ok(Decoded {
                    width: 1,
                    flow: Flow::Next,
                    stack: None,
                    most_patched,
                })
            }
            // BPF_EXIT
            0x95 => {
                unused("dst", dst.into())?;
                unused("src", src.into())?;
                unused("off", off.into())?;
                unused("imm", imm.into())?;
                done(1, Flow::Exit)
            }
            _ => {
                // JEQ, JGT, JGE, JNE, JSGT, JSGE, JLT, JLE, JSLT, JSLE.
                let conditions = [0x10, 0x20, 0x30, 0x50, 0x60, 0x70, 0xa0, 0xb0, 0xc0, 0xd0];
                if !conditions.contains(&(code & 0xf0)) {
                    return Err(unknown());
                }
                operand(code, src, imm)?;
                done(1, Flow::Branch(off))
            }
        },
        // BPF_ALU64
        0x07 => {
            unused("off", off.into())?;
            let op = code & 0xf0;
            if op == 0x80 {
                // BPF_NEG takes no operand.
                if code != 0x87 {
                    return Err(unknown());
                }
                unused("src", src.into())?;
                unused("imm", imm.into())?;
            } else if op > 0xc0 {
                // BPF_END, and anything past it.
                return Err(unknown());
            } else if operand(code, src, imm)? {
                // The kernel refuses a constant divisor of 0, and a constant
                // shift by 64 or more.
                if matches!(op, 0x30 | 0x90) && imm == 0 {
                    return Err("divides by a constant 0".to_string());
                }
                if matches!(op, 0x60 | 0x70 | 0xc0) && !(0..64).contains(&imm) {
                    return Err(format!("shifts by {imm}, outside 0 to 63"));
                }
            }
            writes(dst)?;
            // The kernel guards division and modulo by a register against
            // 0, in about 4 slots.
            let by_register = code & 0x08 != 0 && matches!(op, 0x30 | 0x90);
            Ok(Decoded {
                width: 1,
                flow: Flow::Next,
                stack: None,
                most_patched: if by_register { 8 } else { 1 },
            })
        }
        // BPF_ALU: only a byte swap to big-endian, of 16, 32 or 64 bits.
        // Codegen does all other arithmetic in 64 bits.
        0x04 => {
            if code != 0xdc {
                return Err(unknown());
            }
            unused("src", src.into())?;
            unused("off", off.into())?;
            if !matches!(imm, 16 | 32 | 64) {
                return Err(format!("swaps {imm} bits, not 16, 32 or 64"));
            }
            writes(dst)?;
            done(1, Flow::Next)
        }
        // BPF_JMP32: codegen only compares 64-bit values.
        _ => Err(unknown()),
    }
}

// Checks the operand fields of an ALU or jump instruction: an immediate
// with `src` unused, or a register with `imm` unused. Returns whether the
// operand is an immediate.
fn operand(code: u8, src: u8, imm: i32) -> Result<bool, String> {
    let (field, value) = if code & 0x08 == 0 {
        ("src", i64::from(src))
    } else {
        ("imm", i64::from(imm))
    };
    if value != 0 {
        return Err(format!("sets the unused `{field}` field to {value}"));
    }
    Ok(code & 0x08 == 0)
}

// Checks a `width`-byte access at `off` from r10: inside the stack, and
// aligned, which the kernel always requires of stack accesses. Returns the
// offset.
fn stack(off: i16, width: i64) -> Result<i64, String> {
    let off = i64::from(off);
    if off < -STACK_SIZE || off + width > 0 {
        return Err(format!(
            "a {width}-byte access at r10{off:+} is outside the {STACK_SIZE}-byte stack"
        ));
    }
    if off % width != 0 {
        return Err(format!(
            "a {width}-byte access at r10{off:+} isn't aligned to its size"
        ));
    }
    Ok(off)
}

#[cfg(kani)]
mod proofs {
    use super::*;

    // Formatting error messages from symbolic bytes is far too slow for Kani,
    // so the proofs make every message empty. The proofs cover the checks, and
    // the unit tests cover the messages.
    fn no_message(_: fmt::Arguments<'_>) -> String {
        String::new()
    }

    // Decoding never panics, whatever the bytes of the instruction and the
    // slot after it.
    #[kani::proof]
    #[kani::stub(std::fmt::format, no_message)]
    #[kani::unwind(20)]
    fn decode_never_panics() {
        let insn: [u8; INSN_SIZE] = kani::any();
        let next: [u8; INSN_SIZE] = kani::any();
        let next = kani::any::<bool>().then(|| Slot::new(&next));
        let _ = decode(Slot::new(&insn), next);
    }

    // Allows or refuses a helper arbitrarily, so that the proofs of whole
    // functions don't search the allowlist on every path.
    // `decode_never_panics` uses the real allowlist.
    fn any_answer(_: i32) -> bool {
        kani::any()
    }

    // Checks a function of `N` slots, each with an opcode that the check
    // accepts and arbitrary values in every other field. That gets it past
    // decoding, to the checks on jumps, reachability and the stack. The check
    // must not panic, and a function it accepts must end in `exit` or a jump.
    //
    // One slot takes about a minute. Two take more memory than a workstation
    // has, so longer functions are left to the property tests.
    fn known_opcodes_never_panic<const N: usize>() {
        const CODES: [u8; 12] = [
            0x07, 0x3f, 0xbf, 0x87, 0x18, 0x00, 0x61, 0x7b, 0x05, 0x15, 0x85, 0x95,
        ];
        let mut bytes = [0u8; 3 * INSN_SIZE];
        for slot in 0..N {
            let fields: [u8; INSN_SIZE] = kani::any();
            let code: usize = kani::any();
            kani::assume(code < CODES.len());
            bytes[slot * INSN_SIZE] = CODES[code];
            bytes[slot * INSN_SIZE + 1..(slot + 1) * INSN_SIZE].copy_from_slice(&fields[1..]);
        }
        let bytes = &bytes[..N * INSN_SIZE];
        if bytecode(bytes).is_ok() {
            let last = bytes[bytes.len() - INSN_SIZE];
            assert!(last == 0x95 || last == 0x05 || last == 0x00);
        }
    }

    #[kani::proof]
    #[kani::stub(std::fmt::format, no_message)]
    #[kani::stub(is_allowed, any_answer)]
    #[kani::unwind(3)]
    fn one_slot_never_panics() {
        known_opcodes_never_panic::<1>();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codegen::count_object;
    use crate::codegen::insn::{AluOp, BpfHelperFunction, JmpOp, MapId, Operand, Reg, Size};

    fn bytes(insns: &[Insn]) -> Vec<u8> {
        let mut out = Vec::new();
        for insn in insns {
            insn.encode(&mut out);
        }
        out
    }

    fn mov(dst: Reg, imm: i32) -> Insn {
        Insn::Alu64 {
            op: AluOp::Mov,
            dst,
            src: Operand::Imm(imm),
        }
    }

    // Returns the error for `insns`, which must be refused.
    fn refused(insns: &[Insn]) -> (usize, String) {
        bytecode(&bytes(insns)).expect_err("should be refused")
    }

    // Returns the error for one raw slot followed by `exit`.
    fn refused_raw(slot: [u8; 8]) -> String {
        let mut code = slot.to_vec();
        code.extend(bytes(&[Insn::Exit]));
        bytecode(&code).expect_err("should be refused").1
    }

    // Every helper in `BpfHelperFunction`.
    fn every_helper() -> Vec<BpfHelperFunction> {
        use BpfHelperFunction::*;
        let all = vec![
            MapLookupElem,
            MapUpdateElem,
            MapDeleteElem,
            KtimeGetNs,
            GetSmpProcessorId,
            GetCurrentPidTgid,
            GetCurrentUidGid,
            GetCurrentComm,
            GetCurrentTask,
            GetStack,
            GetCurrentCgroupId,
            GetNsCurrentPidTgid,
            ProbeReadUser,
            ProbeReadKernel,
            ProbeReadUserStr,
            ProbeReadKernelStr,
            RingbufOutput,
            ForEachMapElem,
            Loop,
            GetPrandomU32,
            GetNumaNodeId,
            Jiffies64,
            DPath,
            SeqWrite,
            GetSocketCookie,
        ];
        // This stops compiling when a helper is added but not listed above.
        for helper in &all {
            match helper {
                MapLookupElem | MapUpdateElem | MapDeleteElem | KtimeGetNs | GetSmpProcessorId
                | GetCurrentPidTgid | GetCurrentUidGid | GetCurrentComm | GetCurrentTask
                | GetStack | GetCurrentCgroupId | GetNsCurrentPidTgid | ProbeReadUser
                | ProbeReadKernel | ProbeReadUserStr | ProbeReadKernelStr | RingbufOutput
                | ForEachMapElem | Loop | GetPrandomU32 | GetNumaNodeId | Jiffies64 | DPath
                | SeqWrite | GetSocketCookie => {}
            }
        }
        all
    }

    #[test]
    fn allowlist_matches_the_helpers_codegen_has() {
        let helpers = every_helper();
        for &helper in &helpers {
            assert!(
                ALLOWED_HELPERS.contains(&(helper as i32, helper.name())),
                "{helper:?} is missing from ALLOWED_HELPERS"
            );
        }
        assert_eq!(helpers.len(), ALLOWED_HELPERS.len());
    }

    // Numbers from include/uapi/linux/bpf.h.
    #[test]
    fn allowlist_leaves_out_helpers_that_change_the_system() {
        for (number, name) in [
            (9, "bpf_skb_store_bytes"),
            (12, "bpf_tail_call"),
            (23, "bpf_redirect"),
            (36, "bpf_probe_write_user"),
            (58, "bpf_override_return"),
            (93, "bpf_spin_lock"),
            (109, "bpf_send_signal"),
            (117, "bpf_send_signal_thread"),
            (166, "bpf_sys_bpf"),
            (168, "bpf_sys_close"),
            (187, "bpf_set_retval"),
        ] {
            assert!(
                ALLOWED_HELPERS.iter().all(|&(n, _)| n != number),
                "{name} is allowed"
            );
            // A call to it is refused too. This is built from raw bytes
            // because `Insn` can't express it.
            let imm = number.to_le_bytes();
            let message = refused_raw([0x85, 0, 0, 0, imm[0], imm[1], imm[2], imm[3]]);
            assert_eq!(
                message,
                format!("calls helper {number}, which isn't on the allowlist")
            );
        }
    }

    #[test]
    fn accepts_the_count_program() {
        object(&count_object()).unwrap();
    }

    #[test]
    fn refuses_a_jump_into_an_ld_imm64() {
        let insns = [
            Insn::Jmp {
                op: JmpOp::Eq,
                dst: Reg::R1,
                src: Operand::Imm(0),
                off: 1,
            },
            Insn::LoadImm64 {
                dst: Reg::R0,
                imm: 1 << 40,
            },
            Insn::Exit,
        ];
        assert_eq!(
            refused(&insns),
            (
                0,
                "jumps to slot 2, not the start of an instruction".to_string()
            )
        );
    }

    #[test]
    fn refuses_jumps_out_of_the_function() {
        assert_eq!(
            refused(&[Insn::Ja { off: 1 }, Insn::Exit]).1,
            "jumps to slot 2, not the start of an instruction"
        );
        assert_eq!(
            refused(&[Insn::Ja { off: -2 }, Insn::Exit]).1,
            "jumps to slot -1, not the start of an instruction"
        );
    }

    #[test]
    fn refuses_running_off_the_end() {
        assert_eq!(
            refused(&[mov(Reg::R0, 0)]),
            (0, "runs off the end of the function".to_string())
        );
        let branch_last = Insn::Jmp {
            op: JmpOp::Ne,
            dst: Reg::R0,
            src: Operand::Imm(0),
            off: -2,
        };
        assert_eq!(
            refused(&[mov(Reg::R0, 0), branch_last]),
            (1, "runs off the end of the function".to_string())
        );
    }

    #[test]
    fn refuses_unreachable_code() {
        let insns = [mov(Reg::R0, 0), Insn::Exit, mov(Reg::R0, 1), Insn::Exit];
        assert_eq!(refused(&insns), (2, "can't be reached".to_string()));
    }

    #[test]
    fn accepts_a_loop_back_to_its_top() {
        let insns = [
            mov(Reg::R0, 0),
            Insn::Alu64 {
                op: AluOp::Add,
                dst: Reg::R0,
                src: Operand::Imm(1),
            },
            Insn::Jmp {
                op: JmpOp::Lt,
                dst: Reg::R0,
                src: Operand::Imm(10),
                off: -2,
            },
            Insn::Exit,
        ];
        bytecode(&bytes(&insns)).unwrap();
    }

    #[test]
    fn refuses_writes_to_the_frame_pointer() {
        let message = "writes r10, the read-only frame pointer";
        assert_eq!(refused(&[mov(Reg::R10, 0), Insn::Exit]).1, message);
        let load = Insn::Load {
            size: Size::U64,
            dst: Reg::R10,
            src: Reg::R1,
            off: 0,
        };
        assert_eq!(refused(&[load, Insn::Exit]).1, message);
        let wide = Insn::LoadImm64 {
            dst: Reg::R10,
            imm: 0,
        };
        assert_eq!(refused(&[wide, Insn::Exit]).1, message);
    }

    #[test]
    fn keeps_stack_accesses_inside_the_stack_and_aligned() {
        let store = |size, off| Insn::StoreImm {
            size,
            dst: Reg::R10,
            off,
            imm: 0,
        };
        let load = |size, off| Insn::Load {
            size,
            dst: Reg::R0,
            src: Reg::R10,
            off,
        };
        for ok in [
            store(Size::U64, -512),
            store(Size::U64, -8),
            store(Size::U8, -1),
            load(Size::U32, -4),
            load(Size::U16, -510),
        ] {
            bytecode(&bytes(&[ok, Insn::Exit])).unwrap_or_else(|e| panic!("{ok}: {e:?}"));
        }
        assert_eq!(
            refused(&[store(Size::U64, -520), Insn::Exit]).1,
            "a 8-byte access at r10-520 is outside the 512-byte stack"
        );
        assert_eq!(
            refused(&[load(Size::U32, -2), Insn::Exit]).1,
            "a 4-byte access at r10-2 is outside the 512-byte stack"
        );
        assert_eq!(
            refused(&[load(Size::U64, 0), Insn::Exit]).1,
            "a 8-byte access at r10+0 is outside the 512-byte stack"
        );
        assert_eq!(
            refused(&[store(Size::U32, -6), Insn::Exit]).1,
            "a 4-byte access at r10-6 isn't aligned to its size"
        );
        // Accesses through other registers are left to the verifier.
        let elsewhere = Insn::Store {
            size: Size::U64,
            dst: Reg::R7,
            off: 3,
            src: Reg::R0,
        };
        bytecode(&bytes(&[elsewhere, Insn::Exit])).unwrap();
    }

    #[test]
    fn refuses_constants_the_kernel_refuses() {
        let alu = |op, imm| Insn::Alu64 {
            op,
            dst: Reg::R0,
            src: Operand::Imm(imm),
        };
        assert_eq!(
            refused(&[alu(AluOp::Div, 0), Insn::Exit]).1,
            "divides by a constant 0"
        );
        assert_eq!(
            refused(&[alu(AluOp::Mod, 0), Insn::Exit]).1,
            "divides by a constant 0"
        );
        assert_eq!(
            refused(&[alu(AluOp::Lsh, 64), Insn::Exit]).1,
            "shifts by 64, outside 0 to 63"
        );
        assert_eq!(
            refused(&[alu(AluOp::Arsh, -1), Insn::Exit]).1,
            "shifts by -1, outside 0 to 63"
        );
        bytecode(&bytes(&[alu(AluOp::Rsh, 63), Insn::Exit])).unwrap();
    }

    #[test]
    fn refuses_opcodes_codegen_never_emits() {
        // 32-bit add, a 32-bit jump, an atomic add, a sign-extending load,
        // a byte swap, BPF_JSET, and a legacy packet load.
        for code in [0x04, 0x16, 0xdb, 0x91, 0xd7, 0x45, 0x20] {
            assert_eq!(
                refused_raw([code, 0, 0, 0, 0, 0, 0, 0]),
                format!("opcode {code:#04x} isn't one codegen emits")
            );
        }
    }

    #[test]
    fn refuses_unused_fields_that_are_set() {
        // `exit` with an immediate.
        assert_eq!(
            refused_raw([0x95, 0, 0, 0, 1, 0, 0, 0]),
            "sets the unused `imm` field to 1"
        );
        // A call to a BPF function rather than a helper.
        assert_eq!(
            refused_raw([0x85, 0x10, 0, 0, 1, 0, 0, 0]),
            "sets the unused `src` field to 1"
        );
        // `mov r0, r1` with an offset: `movsx` on newer kernels.
        assert_eq!(
            refused_raw([0xbf, 0x10, 8, 0, 0, 0, 0, 0]),
            "sets the unused `off` field to 8"
        );
        assert_eq!(
            refused_raw([0xb7, 0x0b, 0, 0, 0, 0, 0, 0]),
            "names register r11"
        );
    }

    #[test]
    fn refuses_a_damaged_ld_imm64() {
        let mut code = bytes(&[
            Insn::LoadImm64 {
                dst: Reg::R0,
                imm: 0,
            },
            Insn::Exit,
        ]);
        code[8] = 0x07;
        assert_eq!(
            bytecode(&code).unwrap_err().1,
            "an ld_imm64's second slot holds more than an immediate"
        );
        assert_eq!(
            bytecode(&code[..8]).unwrap_err().1,
            "an ld_imm64 is missing its second slot"
        );
    }

    #[test]
    fn refuses_references_to_missing_maps_and_callbacks() {
        let mut object = count_object();
        let program = &mut object.programs[0];
        let at = program
            .insns
            .iter()
            .position(|i| matches!(i, Insn::LoadMap { .. }))
            .unwrap();
        program.insns[at] = Insn::LoadMap {
            dst: Reg::R1,
            map: MapId(1),
        };
        let violation = super::object(&object).unwrap_err();
        assert_eq!(violation.function, "count_events");
        assert_eq!(violation.slot, 4);
        assert_eq!(
            violation.message,
            "map#1 doesn't exist, out of 1, in `r1 = map#1 ll`"
        );

        program_with_callback_ref(&mut object);
        assert_eq!(
            super::object(&object).unwrap_err().message,
            "callback#0 doesn't exist, out of 0, in `r1 = callback#0 ll`"
        );
    }

    fn program_with_callback_ref(object: &mut Object) {
        let program = &mut object.programs[0];
        program.insns = vec![
            Insn::LoadFunc {
                dst: Reg::R1,
                func: 0,
            },
            mov(Reg::R0, 0),
            Insn::Exit,
        ];
        program.spans = vec![Span::new(0, 0); 3];
    }

    #[test]
    fn counts_the_stack_a_function_names() {
        let store = |off| Insn::StoreImm {
            size: Size::U64,
            dst: Reg::R10,
            off,
            imm: 0,
        };
        let pointer = |off| {
            [
                Insn::Alu64 {
                    op: AluOp::Mov,
                    dst: Reg::R3,
                    src: Operand::Reg(Reg::R10),
                },
                Insn::Alu64 {
                    op: AluOp::Add,
                    dst: Reg::R3,
                    src: Operand::Imm(off),
                },
            ]
        };
        let summary = bytecode(&bytes(&[store(-16), Insn::Exit])).unwrap();
        assert_eq!(
            summary,
            Summary {
                slots: 2,
                stack: 16
            }
        );
        // A pointer passed to a helper counts towards the stack depth.
        let mut insns = vec![store(-16)];
        insns.extend(pointer(-40));
        insns.push(Insn::Exit);
        assert_eq!(bytecode(&bytes(&insns)).unwrap().stack, 40);

        let mut insns = pointer(-520).to_vec();
        insns.push(Insn::Exit);
        assert_eq!(
            refused(&insns),
            (1, "points r3 at r10-520, outside the stack".to_string())
        );
    }

    // Makes a program that uses the stack down to `program` below r10, with a
    // callback that uses it down to `callback`.
    fn with_callback(program: i16, callback: i16) -> Object {
        let store = |off| Insn::StoreImm {
            size: Size::U64,
            dst: Reg::R10,
            off,
            imm: 0,
        };
        let mut object = count_object();
        let main = &mut object.programs[0];
        main.insns = vec![
            store(program),
            Insn::LoadFunc {
                dst: Reg::R2,
                func: 0,
            },
            mov(Reg::R0, 0),
            Insn::Exit,
        ];
        main.spans = vec![Span::new(0, 0); main.insns.len()];
        let insns = vec![store(callback), mov(Reg::R0, 0), Insn::Exit];
        main.callbacks = vec![crate::codegen::Callback {
            kind: crate::codegen::CallbackKind::Loop,
            spans: vec![Span::new(0, 0); insns.len()],
            insns,
        }];
        object
    }

    #[test]
    fn keeps_a_program_and_its_callbacks_within_one_stack() {
        object(&with_callback(-480, -32)).unwrap();
        object(&with_callback(-256, -256)).unwrap();
        // 488 rounds up to 512.
        let violation = object(&with_callback(-488, -32)).unwrap_err();
        assert_eq!(violation.function, "count_events");
        assert_eq!(
            violation.message,
            "its 488 bytes of stack and count_events_loop0's 32 come to 544 once rounded, \
             over the limit of 512"
        );
        // A callback that doesn't use the stack still counts as 32 bytes.
        let mut object = with_callback(-512, -8);
        object.programs[0].callbacks[0].insns.remove(0);
        object.programs[0].callbacks[0].spans.remove(0);
        assert!(super::object(&object).is_err());
    }

    #[test]
    fn counts_callbacks_towards_the_instruction_limit() {
        let mut object = with_callback(-8, -8);
        let program = &mut object.programs[0];
        let filler = MAX_SLOTS / 2;
        let callback = &mut program.callbacks[0];
        callback.insns.splice(0..0, vec![mov(Reg::R0, 0); filler]);
        callback.spans = vec![Span::new(0, 0); callback.insns.len()];
        program.insns.splice(0..0, vec![mov(Reg::R0, 0); filler]);
        program.spans = vec![Span::new(0, 0); program.insns.len()];
        assert_eq!(
            super::object(&object).unwrap_err().message,
            format!(
                "{} instructions with its callbacks is over the limit of {MAX_SLOTS}",
                // `with_callback` makes 5 slots of program and 3 of callback.
                2 * filler + 8
            )
        );
    }

    // 2,000 helper calls take 2,000 slots, but the kernel may grow each to 16,
    // which is too far for a jump across them.
    #[test]
    fn counts_jumps_at_the_size_the_kernel_may_grow_them_to() {
        let skip = |off: usize| Insn::Jmp {
            op: JmpOp::Eq,
            dst: Reg::R0,
            src: Operand::Imm(0),
            off: off as i16,
        };
        let jump_over = |calls: usize, helper| {
            let mut insns = vec![skip(calls)];
            insns.extend(std::iter::repeat_n(Insn::Call(helper), calls));
            insns.push(Insn::Exit);
            bytecode(&bytes(&insns))
        };
        jump_over(2047, BpfHelperFunction::KtimeGetNs).unwrap();
        assert_eq!(
            jump_over(2048, BpfHelperFunction::KtimeGetNs).unwrap_err(),
            (
                0,
                "jumps 32768 instructions once the kernel may have grown them, \
                 past the 16-bit offset"
                    .to_string()
            )
        );
        assert!(jump_over(1024, BpfHelperFunction::Loop).is_err());
        let divide = Insn::Alu64 {
            op: AluOp::Div,
            dst: Reg::R0,
            src: Operand::Reg(Reg::R1),
        };
        let mut insns = vec![skip(4096)];
        insns.extend(std::iter::repeat_n(divide, 4096));
        insns.push(Insn::Exit);
        assert!(bytecode(&bytes(&insns)).is_err());
    }

    #[test]
    fn refuses_empty_and_partial_functions() {
        assert_eq!(
            bytecode(&[]).unwrap_err().1,
            "0 bytes isn't a whole number of instructions"
        );
        assert_eq!(
            bytecode(&[0x95, 0, 0]).unwrap_err().1,
            "3 bytes isn't a whole number of instructions"
        );
    }

    mod props {
        use proptest::prelude::*;

        use super::*;

        proptest! {
            // The check never panics, whatever the bytes.
            #[test]
            fn never_panics(code in prop::collection::vec(any::<u8>(), 0..256)) {
                let _ = bytecode(&code);
            }

            // Random slots with valid opcodes reach the later checks more
            // often than random bytes do.
            #[test]
            fn never_panics_on_known_opcodes(
                slots in prop::collection::vec(
                    (prop::sample::select(vec![
                        0x07u8, 0x0f, 0x18, 0x61, 0x7b, 0x62, 0x05, 0x15, 0x85, 0x95, 0x87, 0x00
                    ]), any::<u8>(), any::<i16>(), any::<i32>()),
                    1..32,
                )
            ) {
                let mut code = Vec::new();
                for (op, regs, off, imm) in slots {
                    code.push(op);
                    code.push(regs);
                    code.extend(off.to_le_bytes());
                    code.extend(imm.to_le_bytes());
                }
                let _ = bytecode(&code);
            }
        }
    }
}
