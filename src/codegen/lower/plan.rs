//! Plans the maps of a program object, and refuses scripts whose maps can't be
//! made.

use super::*;

// The maps of an object, in the order in which the kernel creates them.
pub(super) struct MapDefs(pub(super) Vec<MapDef>);

impl MapDefs {
    pub(super) fn push(&mut self, def: MapDef) -> MapId {
        self.0.push(def);
        MapId(self.0.len() - 1)
    }
}

impl MapDef {
    // An array with one `u64`, which the runtime writes and programs read.
    pub(super) fn one_u64(name: &str) -> MapDef {
        MapDef {
            name: name.to_string(),
            kind: MapType::Array,
            key_size: 4,
            value_size: 8,
            max_entries: 1,
        }
    }
}

// The blocks that run in the kernel.
pub(super) fn kernel_blocks(script: &TypedScript) -> impl Iterator<Item = &TypedBlock> {
    script.blocks.iter().filter(|b| b.kind == BlockKind::Probe)
}

// Every statement in the blocks that run in the kernel, as in [`all_stmts`].
pub(super) fn kernel_stmts(script: &TypedScript) -> impl Iterator<Item = &TypedStmt> {
    kernel_blocks(script).flat_map(|b| all_stmts(&b.stmts))
}

// Returns the size of the largest record that a probe sends to userspace.
pub(super) fn largest_record(script: &TypedScript, formats: &[CompiledFormat]) -> u32 {
    // The record of an action on a map has a value after its header.
    let acts_on_maps = kernel_stmts(script).any(|stmt| {
        matches!(
            stmt,
            TypedStmt::Print { .. }
                | TypedStmt::Clear { .. }
                | TypedStmt::Normalize { .. }
                | TypedStmt::Printa { .. }
        )
    });
    formats
        .iter()
        .map(|f| RECORD_HEADER_SIZE + f.args.size)
        .max()
        .unwrap_or(RECORD_HEADER_SIZE)
        .max(if acts_on_maps {
            RECORD_HEADER_SIZE + 8
        } else {
            0
        })
}

// Plans the kernel's map for each of the script's maps, and adds them to
// `defs`, which must be empty: programs refer to these maps by their index in
// the script. Fails if a key is too large.
pub(super) fn plan_maps(
    script: &TypedScript,
    map_entries: u32,
    errors_layout: ErrorsLayout,
    defs: &mut MapDefs,
) -> Result<Vec<CompiledMap>, Diagnostic> {
    let mut maps = Vec::new();
    for (index, info) in script.maps.iter().enumerate() {
        let mut key = KeyLayout::new(&info.key);
        if info.key.is_empty() && (info.deleted || info.value.is_raw()) && !info.value.has_buckets()
        {
            // Use a one-entry hash with a key of 8 zero bytes. A delete then
            // empties it on every CPU. Strings and tuples also use this,
            // because they are read through `bpf(2)`, like those in maps with
            // keys, which doesn't work for an array.
            key.size = 8;
        }
        let map = CompiledMap {
            info: info.clone(),
            map: MapId(index),
            key,
            stored: info
                .declared
                .is_some_and(|(kind, _)| kind.is_lru())
                .then_some(errors_layout.stored(index)),
        };
        let key_size = map.kernel_key_size();
        if key_size > MAX_KEY_SIZE {
            let note = if map.has_buckets() {
                "integers take 8 bytes, `comm` takes 16, and the bucket of a histogram or series takes 8"
            } else {
                "integers take 8 bytes and `comm` takes 16"
            };
            return Err(Diagnostic::new(
                Code::MapKeyTooLarge,
                info.span,
                format!(
                    "the key of `{}` takes {key_size} bytes, over the limit of {MAX_KEY_SIZE}",
                    info.display_name(),
                ),
            )
            .with_note(note));
        }
        let value_size = value_size(info.value);
        let (array, hash) = match (map.is_shared(), map.is_lru()) {
            (true, false) => (MapType::Array, MapType::Hash),
            (true, true) => (MapType::Array, MapType::LruHash),
            (false, false) => (MapType::PerCpuArray, MapType::PerCpuHash),
            (false, true) => (MapType::PerCpuArray, MapType::LruPerCpuHash),
        };
        defs.push(if map.is_array() {
            MapDef {
                name: format!("m{index}"),
                kind: array,
                key_size: 4,
                value_size,
                max_entries: 1,
            }
        } else {
            MapDef {
                name: format!("m{index}"),
                kind: hash,
                key_size,
                value_size,
                max_entries: info.declared.map_or(map_entries, |(_, entries)| entries),
            }
        });
        maps.push(map);
    }
    Ok(maps)
}

// Plans the map of open starts for each of the script's pairs, and adds them
// to `defs`. Fails if a key is too large.
pub(super) fn plan_pairs(
    script: &TypedScript,
    map_entries: u32,
    defs: &mut MapDefs,
) -> Result<Vec<CompiledPair>, Diagnostic> {
    let mut pairs = Vec::new();
    for (index, info) in script.pairs.iter().enumerate() {
        let key = KeyLayout::new(&info.key);
        if key.size > MAX_KEY_SIZE {
            return Err(Diagnostic::new(
                Code::MapKeyTooLarge,
                info.span,
                format!(
                    "the key of pair `{}` takes {} bytes, over the limit of {MAX_KEY_SIZE}",
                    info.name, key.size
                ),
            ));
        }
        let map = defs.push(MapDef {
            name: format!("pair{index}"),
            kind: MapType::Hash,
            key_size: key.size,
            value_size: CompiledPair::new(info, MapId(0)).map_value_size(),
            max_entries: map_entries,
        });
        pairs.push(CompiledPair::new(info, map));
    }
    Ok(pairs)
}

// Refuses a loop in a probe through a map that can hold more entries than such
// a loop can go through.
pub(super) fn check_map_loops(
    script: &TypedScript,
    maps: &[CompiledMap],
    defs: &[MapDef],
) -> Result<(), Diagnostic> {
    for stmt in kernel_stmts(script) {
        let TypedStmt::MapLoop { map, span, .. } = stmt else {
            continue;
        };
        let entries = defs[maps[map.0].map.0].max_entries;
        if u64::from(entries) <= MAX_LONG_LOOP_PASSES {
            continue;
        }
        let name = maps[map.0].info.display_name();
        let error = Diagnostic::new(
            Code::Unsupported,
            *span,
            format!(
                "`{name}` can hold {entries} entries, but a loop in a probe goes through at most {MAX_LONG_LOOP_PASSES}"
            ),
        );
        return Err(error
            .with_note(format!(
                "give the map less room, as in `let {name} = hash({MAX_LONG_LOOP_PASSES});`"
            ))
            .with_note("or loop in an `interval` or `END` block, which has no such limit"));
    }
    Ok(())
}
