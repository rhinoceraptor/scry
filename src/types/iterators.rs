//! `iter` probes. The kernel runs them once for each object of a kind, such as
//! each task, when we ask it to, rather than when something happens.

use super::places::btf_field;
use super::tracepoint::{Field, FieldSource};
use super::{
    AttachPoint, Builtin, BytesFrom, Code, Diagnostic, Type, TypedBlock, TypedExpr, TypedExprKind,
};
use crate::btf::Btf;

/// The kinds of object that an `iter` probe can go through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IteratorKind {
    /// Every thread.
    Task,
    /// Every open file of every process.
    TaskFile,
    /// Every memory mapping of every process (Linux 5.12).
    TaskVma,
}

/// The arguments of an iterator, and the offsets of what its program needs
/// itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Context {
    pub fields: Vec<Field>,
    /// The offset in the context of the pointer to the object. The kernel runs
    /// the program once more after the last object, and the pointer is then
    /// null.
    pub object: u32,
    /// The offset in the context of the pointer to the object's task.
    pub task: u32,
    /// The offset in a `struct task_struct` of the process ID.
    pub tgid: u32,
}

impl IteratorKind {
    pub const ALL: [IteratorKind; 3] = [
        IteratorKind::Task,
        IteratorKind::TaskFile,
        IteratorKind::TaskVma,
    ];

    /// The name of the iterator in a probe, and in the kernel's
    /// `bpf_iter_NAME`.
    pub fn name(self) -> &'static str {
        match self {
            IteratorKind::Task => "task",
            IteratorKind::TaskFile => "task_file",
            IteratorKind::TaskVma => "task_vma",
        }
    }

    pub fn from_name(name: &str) -> Option<IteratorKind> {
        Self::ALL.into_iter().find(|i| i.name() == name)
    }

    /// The first Linux version that has the iterator.
    pub fn since(self) -> &'static str {
        match self {
            IteratorKind::Task | IteratorKind::TaskFile => "5.8",
            IteratorKind::TaskVma => "5.12",
        }
    }

    /// What the program gets from the kernel, according to the kernel's types.
    /// `None` if the kernel doesn't have this iterator.
    pub fn context(self, btf: &Btf) -> Option<Context> {
        let context = btf.struct_id(&format!("bpf_iter__{}", self.name()))?;
        // The object comes last.
        let names: &[&str] = match self {
            IteratorKind::Task => &["task"],
            IteratorKind::TaskFile => &["task", "fd", "file"],
            IteratorKind::TaskVma => &["task", "vma"],
        };
        let offset = |id, name| {
            let member = btf.member(id, name)?;
            Some((member.ty, member.bit_offset / 8))
        };
        let fields = names
            .iter()
            .map(|name| {
                let (ty, offset) = offset(context, name)?;
                Some(Field {
                    source: FieldSource::Slot,
                    ..btf_field(btf, name.to_string(), ty, offset)
                })
            })
            .collect::<Option<Vec<Field>>>()?;
        Some(Context {
            object: fields.last()?.offset,
            task: fields.first()?.offset,
            tgid: offset(btf.struct_id("task_struct")?, "tgid")?.1,
            fields,
        })
    }
}

/// Whether the kernel lets iterators call `bpf_d_path`, for `path()`. It has
/// since Linux 5.12, which also added this iterator.
pub fn has_path(btf: &Btf) -> bool {
    btf.struct_id("bpf_iter__task_vma").is_some()
}

/// Refuses builtins in an `iter` block that would describe scry. The program
/// always runs in the process that reads the iterator, which is scry,
/// regardless of the object.
pub(super) fn check_block(block: &TypedBlock) -> Result<(), Diagnostic> {
    if !matches!(block.attach.as_slice(), [AttachPoint::Iter { .. }, ..]) {
        return Ok(());
    }
    let mut refused = None;
    super::visit_exprs(&block.stmts, block.predicate.as_ref(), &mut |expr| {
        if refused.is_none() && describes_current_task(expr) {
            refused = Some(expr.span);
        }
    });
    match refused {
        None => Ok(()),
        Some(span) => Err(Diagnostic::new(
            Code::Unsupported,
            span,
            "`iter` probes run in scry's own process, so this would be about scry",
        )
        .with_note(
            "`args.task` is the task it is passed: `args.task->tgid` is its process ID, `args.task->pid` its thread ID and `args.task->comm` its name",
        )),
    }
}

// Whether `expr` itself reads the current task or its memory. This doesn't
// look at the expressions inside it.
fn describes_current_task(expr: &TypedExpr) -> bool {
    if matches!(expr.ty, Type::Stack { .. } | Type::UserSymbol) {
        return true;
    }
    match &expr.kind {
        TypedExprKind::Builtin(builtin) => match builtin {
            Builtin::Pid
            | Builtin::Tid
            | Builtin::Comm
            | Builtin::Uid
            | Builtin::Gid
            | Builtin::Cgroup
            | Builtin::CurTask
            | Builtin::KStack
            | Builtin::UStack
            | Builtin::NsPid
            | Builtin::NsTid => true,
            Builtin::Cpu
            | Builtin::Nsecs
            | Builtin::Elapsed
            | Builtin::Func
            | Builtin::Rand
            | Builtin::NumaId
            | Builtin::Jiffies
            | Builtin::Cpid
            | Builtin::Probe => false,
        },
        TypedExprKind::Load { user, .. }
        | TypedExprKind::ReadStr { user, .. }
        | TypedExprKind::ReadPrefix { user, .. }
        | TypedExprKind::Join { user, .. }
        | TypedExprKind::ReadBytes(BytesFrom::Memory { user, .. }) => *user,
        _ => false,
    }
}
