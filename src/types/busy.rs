//! Warnings about probes that fire very often in blocks with no predicate.

use super::*;

// Tracepoints that fire very often on a busy host, as wildcard patterns for
// `CATEGORY:NAME`.
const BUSY_TRACEPOINTS: &[&str] = &[
    "raw_syscalls:*",
    "sched:sched_switch",
    "sched:sched_wakeup*",
    "sched:sched_waking",
    "sched:sched_stat_*",
    "sched:sched_migrate_task",
    "irq:*",
    "timer:*",
    "kmem:*",
    "skb:*",
    "net:*",
    "napi:*",
    "workqueue:*",
    "exceptions:page_fault_*",
    "lock:*",
    "rcu:*",
    "power:cpu_idle",
];

// The same tracepoints without their categories, for raw tracepoints.
const BUSY_RAW_TRACEPOINTS: &[&str] = &[
    "sys_enter",
    "sys_exit",
    "sched_switch",
    "sched_wakeup*",
    "sched_waking",
    "sched_stat_*",
    "sched_migrate_task",
    "irq_handler_*",
    "softirq_*",
    "tasklet_*",
    "timer_*",
    "hrtimer_*",
    "kmalloc*",
    "kfree",
    "kmem_cache_*",
    "mm_page_*",
    "rss_stat",
    "*_skb*",
    "skb_*",
    "net_dev_*",
    "netif_*",
    "napi_*",
    "workqueue_*",
    "page_fault_*",
    "lock_*",
    "contention_*",
    "rcu_*",
    "cpu_idle",
];

// Kernel functions that run very often, as wildcard patterns.
const BUSY_FUNCTIONS: &[&str] = &[
    "schedule",
    "__schedule",
    "finish_task_switch*",
    "kmalloc",
    "kmalloc_node*",
    "kmalloc_trace*",
    "__kmalloc",
    "__kmalloc_node*",
    "kfree",
    "kmem_cache_alloc*",
    "kmem_cache_free",
    "__alloc_pages*",
    "_raw_spin_*",
    "ktime_get*",
    "rcu_*",
    "copy_user*",
    "__fdget*",
    "fput",
    "find_vma",
    "handle_mm_fault",
];

/// Warns about each kernel block that has no predicate and is on a probe that
/// fires very often, such as `raw_syscalls:sys_enter`, because it slows down
/// the whole host. This isn't needed with `-p`, which limits every probe to
/// one process.
pub fn busy_probe_warnings(script: &TypedScript) -> Vec<Diagnostic> {
    let busy = |point: &AttachPoint| match point {
        AttachPoint::Tracepoint { category, name, .. } => {
            let full = format!("{category}:{name}");
            BUSY_TRACEPOINTS.iter().any(|g| pattern::glob(g, &full))
        }
        AttachPoint::Function { function, .. } => {
            BUSY_FUNCTIONS.iter().any(|g| pattern::glob(g, function))
        }
        AttachPoint::Iter { .. } => false,
        AttachPoint::RawTracepoint { name, .. } => {
            BUSY_RAW_TRACEPOINTS.iter().any(|g| pattern::glob(g, name))
        }
        AttachPoint::Event { event, period, .. } => event.is_busy(*period),
        _ => false,
    };
    let mut warnings: Vec<Diagnostic> = Vec::new();
    for block in &script.blocks {
        // The end of a pair can't have a predicate. The predicate belongs on
        // its start.
        let is_pair_end = matches!(block.stmts.first(), Some(TypedStmt::PairEnd { .. }));
        if block.kind != BlockKind::Probe || block.predicate.is_some() || is_pair_end {
            continue;
        }
        let Some(point) = block.attach.iter().find(|p| busy(p)) else {
            continue;
        };
        // Blocks that were split by probe have the same span, so only warn
        // once.
        if warnings.iter().any(|w| w.span == point.span()) {
            continue;
        }
        warnings.push(
            Diagnostic::warning(
                Code::BusyProbe,
                point.span(),
                format!(
                    "`{}` can fire many thousands of times a second, and this block runs every time",
                    point.name()
                ),
            )
            .with_note("add a predicate such as `/pid == 1234/` or `/comm == \"nginx\"/`, use `-p PID`, or pick a narrower probe"),
        );
    }
    warnings
}
