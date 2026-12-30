//! Builds an in-memory ELF object from a codegen [`Object`], in the layout
//! expected by `aya::Ebpf::load`: a `license` section, a `maps` section of
//! legacy map definitions, and a `tracepoint/NAME` section for each program.
//! If there are callbacks for `bpf_loop`, they go in `.text`, and the object
//! also has BTF that describes every function, which the kernel requires of a
//! program that passes a callback.

use std::ffi::CStr;

use object::write::{Object as ElfObject, Relocation, SectionId, Symbol, SymbolId, SymbolSection};
use object::{
    Architecture, BinaryFormat, Endianness, RelocationFlags, SectionKind, SymbolFlags, SymbolKind,
    SymbolScope,
};

use crate::codegen::insn::{INSN_SIZE, Insn};
use crate::codegen::{CallbackKind, MapDef, Object, Program};

/// The license string embedded in every generated program.
///
/// The kernel only lets a program call GPL-only helpers (such as
/// `bpf_probe_read_kernel` and the ring buffer helpers) if its license is one
/// of the strings in `include/linux/license.h`. `"MPL-2.0"` isn't on that
/// list, but `"Dual MPL/GPL"` is, and it matches the tool's own license.
pub const LICENSE: &CStr = c"Dual MPL/GPL";

/// The name of the section that holds `program`. aya picks the program type
/// from the part before the `/`. We attach programs ourselves, so the rest
/// only needs to be unique.
fn section_name(program: &Program) -> String {
    let kind = match program.attach.first().map_or("tracepoint", |a| a.kind()) {
        "profile" | "software" | "hardware" => "perf_event",
        "usdt" => "uprobe",
        "rawtracepoint" => "tp_btf",
        kind => kind,
    };
    format!("{kind}/{}", program.name)
}

/// Encodes `object`'s programs and maps into ELF bytes that `aya::Ebpf::load`
/// accepts.
///
/// # Panics
///
/// Panics if an instruction refers to a map that `object.maps` doesn't have.
/// That's a codegen bug, not a user error.
pub fn build_object(object: &Object) -> Result<Vec<u8>, object::write::Error> {
    let mut elf = ElfObject::new(BinaryFormat::Elf, Architecture::Bpf, Endianness::Little);

    let license = elf.add_section(Vec::new(), b"license".to_vec(), SectionKind::Data);
    elf.append_section_data(license, LICENSE.to_bytes_with_nul(), 1);

    // One symbol per map, in the same order as `object.maps`, so that
    // `MapId(n)` can find its symbol at `map_symbols[n]`.
    let mut map_symbols = Vec::new();
    if !object.maps.is_empty() {
        let maps = elf.add_section(Vec::new(), b"maps".to_vec(), SectionKind::Data);
        for map in &object.maps {
            let def = legacy_map_def(map);
            let offset = elf.append_section_data(maps, &def, 4);
            let symbol = elf.add_symbol(Symbol {
                name: map.name.clone().into_bytes(),
                value: offset,
                size: def.len() as u64,
                kind: SymbolKind::Data,
                scope: SymbolScope::Dynamic,
                weak: false,
                section: SymbolSection::Section(maps),
                flags: SymbolFlags::None,
            });
            map_symbols.push(symbol);
        }
    }

    // The callbacks of every program go in `.text`, one after another, and
    // each gets a symbol. This holds the offset in `.text` and the symbol of
    // each callback, grouped by program.
    let has_callbacks = object.programs.iter().any(|p| !p.callbacks.is_empty());
    let mut callback_symbols: Vec<Vec<(u64, SymbolId)>> = Vec::new();
    let text =
        has_callbacks.then(|| elf.add_section(Vec::new(), b".text".to_vec(), SectionKind::Text));
    for program in &object.programs {
        let mut symbols = Vec::new();
        for (index, callback) in program.callbacks.iter().enumerate() {
            let text = text.expect("made above for callbacks");
            let mut bytes = Vec::new();
            for insn in &callback.insns {
                insn.encode(&mut bytes);
            }
            let offset = elf.append_section_data(text, &bytes, INSN_SIZE as u64);
            let symbol = elf.add_symbol(Symbol {
                name: program.callback_name(index).into_bytes(),
                value: offset,
                size: bytes.len() as u64,
                kind: SymbolKind::Text,
                scope: SymbolScope::Compilation,
                weak: false,
                section: SymbolSection::Section(text),
                flags: SymbolFlags::None,
            });
            symbols.push((offset, symbol));
        }
        callback_symbols.push(symbols);
    }

    let mut section_names = Vec::new();
    for (program, callbacks) in object.programs.iter().zip(&callback_symbols) {
        let mut bytes = Vec::new();
        for insn in &program.insns {
            insn.encode(&mut bytes);
        }
        let name = section_name(program);
        let section = elf.add_section(Vec::new(), name.clone().into_bytes(), SectionKind::Text);
        section_names.push(name);
        elf.append_section_data(section, &bytes, INSN_SIZE as u64);
        elf.add_symbol(Symbol {
            name: program.name.clone().into_bytes(),
            value: 0,
            size: bytes.len() as u64,
            kind: SymbolKind::Text,
            scope: SymbolScope::Dynamic,
            weak: false,
            section: SymbolSection::Section(section),
            flags: SymbolFlags::None,
        });
        let callback = |func: usize| callbacks[func].1;
        relocate(
            &mut elf,
            section,
            0,
            &program.insns,
            &map_symbols,
            &callback,
        )?;
        for (callback, &(offset, _)) in program.callbacks.iter().zip(callbacks) {
            let text = text.expect("made above for callbacks");
            relocate(
                &mut elf,
                text,
                offset,
                &callback.insns,
                &map_symbols,
                &|_| unreachable!("a callback has no callbacks"),
            )?;
        }
    }

    if has_callbacks {
        let kinds = object.programs.iter().flat_map(|p| &p.callbacks);
        let offsets: Vec<(u64, CallbackKind)> = callback_symbols
            .iter()
            .flatten()
            .zip(kinds)
            .map(|(&(offset, _), callback)| (offset, callback.kind))
            .collect();
        let (btf, btf_ext) = function_btf(&section_names, &offsets);
        let section = elf.add_section(Vec::new(), b".BTF".to_vec(), SectionKind::Metadata);
        elf.append_section_data(section, &btf, 4);
        let section = elf.add_section(Vec::new(), b".BTF.ext".to_vec(), SectionKind::Metadata);
        elf.append_section_data(section, &btf_ext, 4);
    }

    elf.write()
}

// Adds relocations to `insns`, which start at `start` in `section`. Each
// `LoadMap` refers to the symbol of its map, which aya replaces with the map's
// fd. Each `LoadFunc` refers to the symbol of its callback, which aya links
// in.
//
// Relocation offsets count 8-byte slots, and both of these instructions take
// two, so this tracks the slot rather than the instruction index. The addend
// must stay 0, because the `object` crate stores REL addends in the
// instruction bytes.
fn relocate(
    elf: &mut ElfObject,
    section: SectionId,
    start: u64,
    insns: &[Insn],
    map_symbols: &[SymbolId],
    callback: &dyn Fn(usize) -> SymbolId,
) -> Result<(), object::write::Error> {
    let mut slot = 0;
    for insn in insns {
        let symbol = match insn {
            Insn::LoadMap { map, .. } => Some(*map_symbols.get(map.0).unwrap_or_else(|| {
                panic!(
                    "an instruction refers to {map:?}, but there are only {} maps",
                    map_symbols.len(),
                )
            })),
            Insn::LoadFunc { func, .. } => Some(callback(*func)),
            _ => None,
        };
        if let Some(symbol) = symbol {
            elf.add_relocation(
                section,
                Relocation {
                    offset: start + (slot * INSN_SIZE) as u64,
                    symbol,
                    addend: 0,
                    flags: RelocationFlags::Elf {
                        r_type: object::elf::R_BPF_64_64,
                    },
                },
            )?;
        }
        slot += insn.slots();
    }
    Ok(())
}

const BTF_MAGIC: u16 = 0xeb9f;
const BTF_KIND_INT: u32 = 1;
const BTF_KIND_PTR: u32 = 2;
const BTF_KIND_FUNC: u32 = 12;
const BTF_KIND_FUNC_PROTO: u32 = 13;
const BTF_INT_SIGNED: u32 = 1 << 24;
const BTF_FUNC_STATIC: u32 = 0;
// The type ID given to programs by `function_btf`.
pub(crate) const BTF_PROGRAM: u32 = 6;
pub(crate) const BTF_LOOP: u32 = 4;
pub(crate) const BTF_MAP_ELEMENT: u32 = 8;

/// The type ID given to callbacks of `kind` by `function_btf`.
pub(crate) fn callback_btf(kind: CallbackKind) -> u32 {
    match kind {
        CallbackKind::Loop => BTF_LOOP,
        CallbackKind::MapElement => BTF_MAP_ELEMENT,
    }
}

// Builds the BTF that the kernel requires to accept a callback: `.BTF`, with a
// type for every function, and `.BTF.ext`, which says where each function
// starts.
//
// All programs share one type, `long scry_program(void *ctx)`. The callbacks
// have one for each helper that calls them:
// `long scry_loop(long index, void *ctx)` and
// `long scry_map_element(void *map, void *key, void *value, void *ctx)`. The
// functions are all static, as the kernel requires of a callback.
pub(crate) fn function_btf(
    section_names: &[String],
    callbacks: &[(u64, CallbackKind)],
) -> (Vec<u8>, Vec<u8>) {
    let mut strings = vec![0u8];
    let mut string = |text: &str| {
        let offset = strings.len() as u32;
        strings.extend(text.as_bytes());
        strings.push(0);
        offset
    };
    let mut types = Vec::new();
    let mut words = |values: &[u32]| values.iter().for_each(|v| types.extend(v.to_le_bytes()));
    let info = |kind: u32, vlen: u32| (kind << 24) | vlen;
    // 1: long. 2: void *.
    words(&[
        string("long"),
        info(BTF_KIND_INT, 0),
        8,
        BTF_INT_SIGNED | 64,
    ]);
    words(&[0, info(BTF_KIND_PTR, 0), 0]);
    // 3, 4: the prototype and function of `bpf_loop` callbacks.
    let (index, ctx) = (string("index"), string("ctx"));
    words(&[0, info(BTF_KIND_FUNC_PROTO, 2), 1, index, 1, ctx, 2]);
    words(&[string("scry_loop"), info(BTF_KIND_FUNC, BTF_FUNC_STATIC), 3]);
    // 5, 6: the prototype and function of programs.
    words(&[0, info(BTF_KIND_FUNC_PROTO, 1), 1, ctx, 2]);
    words(&[
        string("scry_program"),
        info(BTF_KIND_FUNC, BTF_FUNC_STATIC),
        5,
    ]);
    // 7, 8: the prototype and function of `bpf_for_each_map_elem` callbacks.
    let (map, key, value) = (string("map"), string("key"), string("value"));
    words(&[0, info(BTF_KIND_FUNC_PROTO, 4), 1]);
    words(&[map, 2, key, 2, value, 2, ctx, 2]);
    words(&[
        string("scry_map_element"),
        info(BTF_KIND_FUNC, BTF_FUNC_STATIC),
        7,
    ]);

    // func_info has the size of a record, then for each section its name, the
    // number of records, and the byte offset and type of each one.
    let mut func_info = Vec::new();
    let mut put = |value: u32| func_info.extend(value.to_le_bytes());
    put(8);
    for name in section_names {
        put(string(name));
        put(1);
        put(0);
        put(BTF_PROGRAM);
    }
    put(string(".text"));
    put(callbacks.len() as u32);
    for &(offset, kind) in callbacks {
        put(offset as u32);
        put(callback_btf(kind));
    }

    let mut btf = Vec::new();
    btf.extend(BTF_MAGIC.to_le_bytes());
    btf.extend([1, 0]);
    for value in [
        24,
        0,
        types.len() as u32,
        types.len() as u32,
        strings.len() as u32,
    ] {
        btf.extend(value.to_le_bytes());
    }
    btf.extend(&types);
    btf.extend(&strings);

    let mut ext = Vec::new();
    ext.extend(BTF_MAGIC.to_le_bytes());
    ext.extend([1, 0]);
    let len = func_info.len() as u32;
    for value in [32, 0, len, len, 0, len, 0] {
        ext.extend(value.to_le_bytes());
    }
    ext.extend(&func_info);
    (btf, ext)
}

/// Encodes `map` as a legacy `struct bpf_map_def`: seven little-endian `u32`
/// fields, which is what aya expects to find in the `maps` section.
fn legacy_map_def(map: &MapDef) -> Vec<u8> {
    let MapDef {
        name: _,
        kind,
        key_size,
        value_size,
        max_entries,
    } = map;
    let map_flags = 0;
    let id = 0;
    let pinning_none = 0;

    let fields: [u32; 7] = [
        kind.kernel_map_type(),
        *key_size,
        *value_size,
        *max_entries,
        map_flags,
        id,
        pinning_none,
    ];
    fields
        .iter()
        .flat_map(|field| field.to_le_bytes())
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use aya_obj::Map;
    use aya_obj::generated::BPF_PSEUDO_MAP_FD;
    use aya_obj::maps::PinningType;
    use object::{Object as _, ObjectSection as _, ObjectSymbol as _};

    use super::*;
    use crate::codegen::count_object;

    // Helpers shared by the tests below.

    fn count_elf() -> Vec<u8> {
        build_object(&count_object()).expect("building the count program's ELF failed")
    }

    fn count_program() -> Program {
        count_object().programs.remove(0)
    }

    fn load_map_slot(program: &Program) -> usize {
        let mut slot = 0;
        for insn in &program.insns {
            if let Insn::LoadMap { .. } = insn {
                return slot;
            }
            slot += insn.slots();
        }
        panic!("program {:?} has no LoadMap instruction", program.name);
    }

    #[test]
    fn aya_finds_the_tracepoint_program() {
        let program = count_program();
        let obj = aya_obj::Object::parse(&count_elf()).unwrap();

        let parsed = &obj.programs["count_events"];
        assert!(matches!(
            parsed.section,
            aya_obj::ProgramSection::TracePoint
        ));

        let function = &obj.functions[&parsed.function_key()];
        let slots: usize = program.insns.iter().map(Insn::slots).sum();
        assert_eq!(function.instructions.len(), slots);
    }

    #[test]
    fn aya_reads_the_map_definition() {
        let obj = aya_obj::Object::parse(&count_elf()).unwrap();

        let map = &obj.maps["counts"];
        assert!(matches!(map, Map::Legacy(_)));
        assert_eq!(map.map_type(), 6);
        assert_eq!(map.key_size(), 4);
        assert_eq!(map.value_size(), 8);
        assert_eq!(map.max_entries(), 1);
        assert_eq!(map.pinning(), PinningType::None);
    }

    #[test]
    fn aya_reads_the_license() {
        let obj = aya_obj::Object::parse(&count_elf()).unwrap();
        assert_eq!(obj.license.as_c_str(), LICENSE);
    }

    #[test]
    fn aya_patches_the_map_fd_into_load_map() {
        let program = count_program();
        let mut obj = aya_obj::Object::parse(&count_elf()).unwrap();
        let fake_fd = 42;

        let map = obj.maps["counts"].clone();
        obj.relocate_maps([("counts", fake_fd, &map)].into_iter(), &HashSet::new())
            .unwrap();

        let function = &obj.functions[&obj.programs["count_events"].function_key()];
        let slot = load_map_slot(&program);
        let first = function.instructions[slot];
        let second = function.instructions[slot + 1];
        assert_eq!(first.code, 0x18);
        assert_eq!(u32::from(first.src_reg()), BPF_PSEUDO_MAP_FD);
        assert_eq!(first.imm, fake_fd);
        assert_eq!(second.imm, 0);
    }

    #[test]
    fn relocation_targets_the_map_symbol_and_leaves_bytes_alone() {
        let program = count_program();
        let bytes = count_elf();
        let file = object::File::parse(&*bytes).unwrap();
        let section = file.section_by_name(&section_name(&program)).unwrap();

        let mut expected = Vec::new();
        for insn in &program.insns {
            insn.encode(&mut expected);
        }
        assert_eq!(section.data().unwrap(), expected);

        let relocations: Vec<_> = section.relocations().collect();
        assert_eq!(relocations.len(), 1);
        let (offset, relocation) = &relocations[0];
        assert_eq!(*offset, (load_map_slot(&program) * INSN_SIZE) as u64);
        assert_eq!(
            relocation.flags(),
            RelocationFlags::Elf {
                r_type: object::elf::R_BPF_64_64
            }
        );
        let object::RelocationTarget::Symbol(index) = relocation.target() else {
            panic!(
                "relocation target is {:?}, not a symbol",
                relocation.target()
            );
        };
        assert_eq!(
            file.symbol_by_index(index).unwrap().name().unwrap(),
            "counts"
        );
    }

    #[test]
    fn writes_each_program_with_its_own_relocations() {
        let mut object = count_object();
        let mut second = object.programs[0].clone();
        second.name = "second".to_string();
        object.programs.push(second);
        let mut obj = aya_obj::Object::parse(&build_object(&object).unwrap()).unwrap();
        assert_eq!(obj.programs.len(), 2);

        let map = obj.maps["counts"].clone();
        obj.relocate_maps([("counts", 7, &map)].into_iter(), &HashSet::new())
            .unwrap();
        let slot = load_map_slot(&object.programs[0]);
        for name in ["count_events", "second"] {
            let function = &obj.functions[&obj.programs[name].function_key()];
            assert_eq!(function.instructions[slot].imm, 7, "{name}");
        }
    }

    #[test]
    fn links_callbacks_in_with_their_btf() {
        use crate::codegen::Callback;
        use crate::codegen::insn::{AluOp, Operand, Reg};
        use crate::syntax::span::Span;
        let mut object = count_object();
        let program = &mut object.programs[0];
        let callback = vec![
            Insn::Alu64 {
                op: AluOp::Mov,
                dst: Reg::R0,
                src: Operand::Imm(0),
            },
            Insn::Exit,
        ];
        program.callbacks.push(Callback {
            kind: CallbackKind::MapElement,
            spans: vec![Span::new(0, 0); callback.len()],
            insns: callback.clone(),
        });
        let at = program.insns.len() - 1;
        program.insns.insert(
            at,
            Insn::LoadFunc {
                dst: Reg::R2,
                func: 0,
            },
        );
        program.spans.insert(at, Span::new(0, 0));
        let own: usize = program.insns.iter().map(|i| i.slots()).sum();

        let mut obj = aya_obj::Object::parse(&build_object(&object).unwrap()).unwrap();
        let text: HashSet<usize> = obj.functions.keys().map(|(section, _)| *section).collect();
        let map = obj.maps["counts"].clone();
        obj.relocate_maps([("counts", 7, &map)].into_iter(), &text)
            .unwrap();
        obj.relocate_calls(&text).unwrap();

        let function = &obj.functions[&obj.programs["count_events"].function_key()];
        assert_eq!(function.instructions.len(), own + callback.len());
        let slot = own - 3;
        let load = function.instructions[slot];
        assert_eq!(load.code, 0x18);
        assert_eq!(load.src_reg(), 4, "BPF_PSEUDO_FUNC");
        // The offset counts from the instruction after the ld_imm64.
        assert_eq!(load.imm as usize, own - slot - 1);
        // One func_info record for the program and one for its callback.
        let records: Vec<(u32, u32)> = function
            .func_info
            .func_info
            .iter()
            .map(|r| (r.insn_off, r.type_id))
            .collect();
        assert_eq!(records, [(0, BTF_PROGRAM), (own as u32, BTF_MAP_ELEMENT)]);
    }
}
