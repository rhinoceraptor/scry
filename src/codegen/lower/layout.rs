//! The layouts shared by the programs of a script: the counters in the errors
//! map.

use super::*;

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
