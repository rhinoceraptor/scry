//! The layouts shared by the programs of a script: the counters in the errors
//! map, and the parts of the scratch buffer.

use super::*;
use crate::types::children;

/// The problems counted for each pair in [`Compiled::errors`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairCounter {
    /// A start for a key that was already open. It replaced the earlier one.
    Restarted = 0,
    /// An end with no open start for its key.
    Unmatched = 1,
    /// A start that couldn't be recorded, because the map was full.
    Dropped = 2,
    /// A start for a nested pair that already had [`MAX_NESTING`] open.
    TooDeep = 3,
}

/// How many counters each pair has in [`Compiled::errors`].
const PAIR_COUNTERS: u32 = 4;

/// Where each counter is in [`Compiled::errors`]. In order, there is one for
/// each map, one for lost events, those of each pair, one for loops that were
/// cut short, and one for each map that evicts entries.
#[derive(Debug, Clone, Copy)]
pub struct ErrorsLayout {
    maps: u32,
    pairs: u32,
}

impl ErrorsLayout {
    /// The layout for a script with this many maps and pairs.
    pub(super) fn new(maps: usize, pairs: usize) -> ErrorsLayout {
        ErrorsLayout {
            maps: maps as u32,
            pairs: pairs as u32,
        }
    }

    /// The counter for updates of a map that failed, usually because the map
    /// was full.
    pub fn failed_updates(self, map: usize) -> u32 {
        map as u32
    }

    /// The counter for events that were lost because the ring buffer was full.
    pub fn lost_events(self) -> u32 {
        self.maps
    }

    /// One of the counters of a pair.
    pub fn pair(self, pair: usize, counter: PairCounter) -> u32 {
        self.lost_events() + 1 + PAIR_COUNTERS * pair as u32 + counter as u32
    }

    /// The counter for loops that reached their limit on passes.
    pub fn cut_loops(self) -> u32 {
        self.lost_events() + 1 + PAIR_COUNTERS * self.pairs
    }

    /// The counter behind [`CompiledMap::stored`], for a map that evicts
    /// entries.
    pub(super) fn stored(self, map: usize) -> u32 {
        self.cut_loops() + 1 + map as u32
    }

    /// The number of counters, if `maps` are the script's maps. The ones for
    /// maps that evict entries only go as far as the last such map.
    pub(super) fn size(self, maps: &[CompiledMap]) -> u32 {
        let last = maps.iter().filter_map(|m| m.stored).max();
        last.unwrap_or(self.cut_loops()) + 1
    }
}

/// How deeply string comparisons and functions can nest.
const MAX_COMPARE_DEPTH: u32 = 4;

/// How deeply map reads can be nested in a probe, with one inside the key of
/// another.
const MAX_READ_DEPTH: u32 = 4;

/// The size of the scratch space for one level of string comparisons, which
/// holds two operands of the longest string.
pub(super) const COMPARE_AREA: u32 = 2 * MAX_STR_LEN as u32;

/// Where each part of the scratch buffer starts. The parts are in this order,
/// after the space at the start where keys and records are built.
#[derive(Clone, Copy)]
pub(super) struct ScratchLayout {
    /// The block's variables.
    pub vars: i16,
    /// Where string comparisons copy their operands. Each level of nested
    /// comparisons has an area of `string_area` bytes.
    pub strings: i16,
    pub string_area: i16,
    /// Where the frames of a stack are read.
    pub stack: i16,
    /// Where the key of a map read is built. A read in the key of another read
    /// uses the next area of `lookup_size` bytes.
    pub lookup: i16,
    pub lookup_size: i16,
    /// Where the start time and kept values of a pair are built.
    pub pair: i16,
    /// The size of the whole buffer.
    pub size: u32,
}

impl ScratchLayout {
    /// Makes each part large enough for every probe in `script`.
    /// `largest_record` is the size of the largest record sent to userspace,
    /// and `stack_size` that of a stack's frames, or 0 if there are none.
    /// Fails if expressions are nested too deeply.
    pub fn new(
        script: &TypedScript,
        maps: &[CompiledMap],
        pairs: &[CompiledPair],
        largest_record: u32,
        stack_size: u32,
    ) -> Result<ScratchLayout, Diagnostic> {
        let vars = build_size(script, maps, pairs)
            .max(largest_record)
            .next_multiple_of(8);
        let strings = vars
            + kernel_blocks(script)
                .map(|b| b.vars.iter().sum::<u32>())
                .max()
                .unwrap_or(0);
        let mut compare_depth = 0;
        let mut string_area = COMPARE_AREA;
        for block in kernel_blocks(script) {
            let depth = block_compare_depth(block);
            if depth > MAX_COMPARE_DEPTH {
                return Err(Diagnostic::new(
                    Code::ExpressionTooComplex,
                    block.span,
                    format!(
                        "string functions and comparisons are nested {depth} deep, over the limit of {MAX_COMPARE_DEPTH}"
                    ),
                ));
            }
            compare_depth = compare_depth.max(depth);
            visit_exprs(&block.stmts, block.predicate.as_ref(), &mut |e| {
                if strings::finds_variable(e) {
                    string_area = strings::SEARCH_AREA;
                }
            });
        }
        let stack = strings + compare_depth * string_area;
        // Keys of map reads need their own space because maps can be read
        // while keys and records are being built.
        let lookup = stack + stack_size;
        let lookup_size = lookup_size(script, maps, pairs);
        let mut read_depth = 0;
        for block in kernel_blocks(script) {
            let depth = block_read_depth(block);
            if depth > MAX_READ_DEPTH {
                return Err(Diagnostic::new(
                    Code::ExpressionTooComplex,
                    block.span,
                    format!(
                        "map reads are nested {depth} deep, over the limit of {MAX_READ_DEPTH}"
                    ),
                ));
            }
            read_depth = read_depth.max(depth);
        }
        let pair = lookup + lookup_size * read_depth.max(1);
        // The start of a nested pair also needs room to build an empty stack.
        let pair_size = pairs
            .iter()
            .map(|p| p.value.size + if p.info.nested { p.map_value_size() } else { 0 })
            .max()
            .unwrap_or(0);
        Ok(ScratchLayout {
            vars: vars as i16,
            strings: strings as i16,
            string_area: string_area as i16,
            stack: stack as i16,
            lookup: lookup as i16,
            lookup_size: lookup_size as i16,
            pair: pair as i16,
            size: pair + pair_size,
        })
    }
}

// Returns how much space the start of scratch needs, apart from records. It is
// used to build:
//
// - keys, each followed by its value when updating a map of strings or tuples
// - tuples that are written out to assign to a variable, before they are
//   copied there
// - strings calculated from the variable that they are assigned to
fn build_size(script: &TypedScript, maps: &[CompiledMap], pairs: &[CompiledPair]) -> u32 {
    let map_keys = maps.iter().map(|m| {
        m.kernel_key_size()
            + if m.is_raw() {
                value_size(m.info.value)
            } else {
                0
            }
    });
    let pair_keys = pairs.iter().map(|p| p.key.size);
    let tuples = kernel_blocks(script)
        .flat_map(|b| &b.var_types)
        .filter(|t| matches!(t, Type::Tuple(_)))
        .map(|t| t.size());
    let strings = kernel_stmts(script).filter_map(|stmt| match stmt {
        TypedStmt::Let { var, value, .. } if reads_var(value, *var) => Some(value.ty.size()),
        _ => None,
    });
    map_keys
        .chain(pair_keys)
        .chain(tuples)
        .chain(strings)
        .max()
        .unwrap_or(0)
}

// Returns the size of the largest key that is looked up in a probe. That is
// the key of any map that a probe reads (which can only be a shared map) or
// checks with `has_key()`, and of any pair whose open starts are read.
fn lookup_size(script: &TypedScript, maps: &[CompiledMap], pairs: &[CompiledPair]) -> u32 {
    let mut looked_in = vec![false; maps.len()];
    let mut starts_read = vec![false; pairs.len()];
    for block in &script.blocks {
        visit_exprs(
            &block.stmts,
            block.predicate.as_ref(),
            &mut |e| match &e.kind {
                TypedExprKind::HasKey { map, .. } => looked_in[map.0] = true,
                TypedExprKind::OpenStart { pair, .. } => starts_read[*pair] = true,
                _ => {}
            },
        );
    }
    let map_keys = maps
        .iter()
        .zip(&looked_in)
        .filter(|(m, looked)| m.is_shared() || **looked)
        .map(|(m, _)| m.key.size);
    let pair_keys = pairs
        .iter()
        .zip(&starts_read)
        .filter(|(_, read)| **read)
        .map(|(p, _)| p.key.size);
    map_keys.chain(pair_keys).max().unwrap_or(0)
}

// Returns how deeply map reads are nested in a block: 1 for `@a[tid]`, 2 for
// `@a[@b[tid]]`.
fn block_read_depth(block: &TypedBlock) -> u32 {
    fn depth(expr: &TypedExpr) -> u32 {
        let inner = children(expr).into_iter().map(depth).max().unwrap_or(0);
        match expr.kind {
            TypedExprKind::MapRead { .. }
            | TypedExprKind::HasKey { .. }
            | TypedExprKind::OpenStart { .. } => inner + 1,
            _ => inner,
        }
    }
    let mut deepest = 0;
    visit_exprs(&block.stmts, block.predicate.as_ref(), &mut |e| {
        deepest = deepest.max(depth(e))
    });
    deepest
}

// Returns how deeply string comparisons are nested in a block: 0 if there are
// none, 1 if no comparison has another one in its operands, and so on.
pub(super) fn block_compare_depth(block: &TypedBlock) -> u32 {
    fn depth(expr: &TypedExpr) -> u32 {
        let inner = children(expr).into_iter().map(depth).max().unwrap_or(0);
        inner + u32::from(uses_string_area(expr))
    }
    let mut deepest = 0;
    visit_exprs(&block.stmts, block.predicate.as_ref(), &mut |e| {
        deepest = deepest.max(depth(e))
    });
    deepest
}

// Whether evaluating an expression copies strings into an area of its own.
fn uses_string_area(expr: &TypedExpr) -> bool {
    match &expr.kind {
        TypedExprKind::Binary { lhs, .. } => !lhs.ty.is_int(),
        TypedExprKind::StrNcmp { .. }
        | TypedExprKind::StrLen(_)
        | TypedExprKind::StrConcat { .. }
        | TypedExprKind::StrSearch { .. } => true,
        _ => false,
    }
}
