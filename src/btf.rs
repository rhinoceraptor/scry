//! Reading kernel types from BTF, such as `/sys/kernel/btf/vmlinux`.
//!
//! The type checker uses this to find a kernel function's parameters and
//! return type, and the offsets of struct members. Offsets are read from
//! the BTF of the machine being traced and written into the program as
//! constants, so no CO-RE relocations are needed.
//!
//! The format: a header, a type section and a string section. Each type is
//! a 12-byte record followed by data that depends on its kind. Type IDs
//! count from 1 in the order the types appear; 0 means `void`.

use std::collections::HashMap;
use std::fmt;
use std::sync::OnceLock;

/// Where the running kernel describes its own types.
pub const VMLINUX: &str = "/sys/kernel/btf/vmlinux";

const MAGIC: u16 = 0xeb9f;
const HEADER_LEN: usize = 24;
/// The most anonymous structs and unions, typedefs and modifiers that a lookup
/// follows, one inside another, before it gives up. Real kernels stay far
/// below this.
const MAX_DEPTH: usize = 32;
/// The most anonymous structs and unions that one member lookup looks inside
/// before it gives up. The depth limit alone isn't enough: if the members of a
/// struct point back at the struct itself, the lookup can branch at every
/// level and would take practically forever.
const MAX_ANONYMOUS: usize = 4096;

/// A type's ID in a [`Btf`]. 0 is `void`.
pub type TypeId = u32;

/// Kernel types read from BTF.
///
/// A kernel module has split BTF, which only describes the module's own types
/// and continues the numbering of the kernel's BTF (its base). Type IDs and
/// string offsets, and here also the member and parameter indexes, start where
/// the base's end. A split `Btf` looks up anything below its own start in the
/// base, so it covers the kernel's types as well as the module's.
pub struct Btf {
    base: Option<&'static Btf>,
    // The first type ID, string offset, member index and parameter index that
    // belong to this BTF rather than its base. All are 0 without a base.
    first_type: u32,
    first_string: u32,
    first_member: u32,
    first_param: u32,
    first_value: u32,
    strings: Vec<u8>,
    // Without a base, `void` is at index 0, so a type's ID is also its index.
    types: Vec<Kind>,
    members: Vec<Member>,
    params: Vec<Param>,
    values: Vec<EnumValue>,
    // This BTF's own functions.
    functions: OnceLock<HashMap<String, TypeId>>,
    // This BTF's own `btf_trace_NAME` typedefs, keyed by NAME.
    raw_tracepoints: OnceLock<HashMap<String, TypeId>>,
}

/// What a type is. Names are offsets into the string section; read them
/// with [`Btf::name`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    Void,
    Int {
        name: u32,
        size: u32,
        signed: bool,
        /// Whether BTF marks it as a bool or char.
        bool: bool,
    },
    Ptr {
        to: TypeId,
    },
    Array {
        elem: TypeId,
        len: u32,
    },
    Struct(Composite),
    Union(Composite),
    Enum {
        name: u32,
        size: u32,
        signed: bool,
        /// The range of the enum's values, for [`Btf::enum_values`].
        values: (u32, u32),
    },
    /// A struct or union declared but not defined here.
    Fwd {
        name: u32,
        union: bool,
    },
    Typedef {
        name: u32,
        to: TypeId,
    },
    /// `const`, `volatile`, `restrict` or a type tag. None of them change how
    /// the type is read.
    Modifier {
        to: TypeId,
        what: &'static str,
    },
    Func {
        name: u32,
        proto: TypeId,
    },
    FuncProto {
        ret: TypeId,
        params: (u32, u32),
    },
    Float {
        name: u32,
        size: u32,
    },
    /// Variables, data sections and declaration tags, which we don't use.
    Other,
}

/// A struct or union: its name, size in bytes, and a range of
/// [`Btf::members`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Composite {
    pub name: u32,
    pub size: u32,
    members: (u32, u32),
}

/// A member of a struct or union.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Member {
    /// 0 for an anonymous struct or union member.
    pub name: u32,
    pub ty: TypeId,
    pub bit_offset: u32,
    /// Non-zero for a bitfield.
    pub bitfield_size: u32,
}

/// One of an enum's names and its value. The values of a signed enum are
/// sign-extended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnumValue {
    pub name: u32,
    pub value: u64,
}

/// A function parameter. Its name is 0 when the BTF doesn't give one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Param {
    pub name: u32,
    pub ty: TypeId,
}

/// A kernel function's signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    pub params: Vec<(String, TypeId)>,
    /// 0 for `void`.
    pub ret: TypeId,
}

/// A member found by [`Btf::member`], with its offset from the start of the
/// outer struct, through any anonymous structs and unions in between.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FoundMember {
    pub ty: TypeId,
    pub bit_offset: u32,
    pub bitfield_size: u32,
}

/// The prefix of the names of the typedefs that describe tracepoints.
pub const RAW_TRACEPOINT_PREFIX: &str = "btf_trace_";

impl fmt::Debug for Btf {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "Btf {{ {} types }}", self.types.len())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtfError(String);

impl fmt::Display for BtfError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BtfError {}

fn error(message: impl Into<String>) -> BtfError {
    BtfError(message.into())
}

// Reads integers from a byte slice, returning an error rather than panicking
// when the data is cut short.
struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn u32(&mut self) -> Result<u32, BtfError> {
        let bytes = self
            .data
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| error("the type section ends in the middle of a type"))?;
        self.pos += 4;
        Ok(u32::from_ne_bytes(bytes.try_into().unwrap()))
    }
}

impl Btf {
    /// Reads the running kernel's types.
    pub fn vmlinux() -> Result<Btf, BtfError> {
        let data =
            std::fs::read(VMLINUX).map_err(|err| error(format!("can't read {VMLINUX}: {err}")))?;
        Btf::parse(&data)
    }

    /// Parses BTF in this machine's byte order.
    pub fn parse(data: &[u8]) -> Result<Btf, BtfError> {
        Btf::parse_with(data, None)
    }

    /// Parses a kernel module's split BTF, whose type IDs and strings continue
    /// those of `base`.
    pub fn parse_split(data: &[u8], base: &'static Btf) -> Result<Btf, BtfError> {
        Btf::parse_with(data, Some(base))
    }

    fn parse_with(data: &[u8], base: Option<&'static Btf>) -> Result<Btf, BtfError> {
        let field = |at: usize, len: usize| {
            data.get(at..at + len)
                .ok_or_else(|| error("the BTF header is cut short"))
        };
        let magic = u16::from_ne_bytes(field(0, 2)?.try_into().unwrap());
        if magic != MAGIC {
            return Err(error(if magic == MAGIC.swap_bytes() {
                "the BTF is in the other byte order"
            } else {
                "this isn't BTF"
            }));
        }
        let word = |at| Ok::<u32, BtfError>(u32::from_ne_bytes(field(at, 4)?.try_into().unwrap()));
        let header_len = word(4)? as usize;
        if header_len < HEADER_LEN {
            return Err(error("the BTF header is too short"));
        }
        let section = |off: u32, len: u32| {
            let start = header_len
                .checked_add(off as usize)
                .ok_or_else(|| error("a BTF section is out of bounds"))?;
            data.get(start..start.saturating_add(len as usize))
                .filter(|s| s.len() == len as usize)
                .ok_or_else(|| error("a BTF section is out of bounds"))
        };
        let type_section = section(word(8)?, word(12)?)?;
        let strings = section(word(16)?, word(20)?)?.to_vec();

        let mut btf = Btf {
            base,
            first_type: base.map_or(0, |b| b.len() as u32),
            first_string: base.map_or(0, |b| b.first_string + b.strings.len() as u32),
            first_member: base.map_or(0, |b| b.first_member + b.members.len() as u32),
            first_param: base.map_or(0, |b| b.first_param + b.params.len() as u32),
            first_value: base.map_or(0, |b| b.first_value + b.values.len() as u32),
            strings,
            // Split BTF has no `void` of its own: its first type follows
            // the base's last.
            types: if base.is_some() {
                Vec::new()
            } else {
                vec![Kind::Void]
            },
            members: Vec::new(),
            params: Vec::new(),
            values: Vec::new(),
            functions: OnceLock::new(),
            raw_tracepoints: OnceLock::new(),
        };
        let mut reader = Reader {
            data: type_section,
            pos: 0,
        };
        while reader.pos < type_section.len() {
            let kind = btf.read_type(&mut reader)?;
            btf.types.push(kind);
        }
        Ok(btf)
    }

    fn read_type(&mut self, r: &mut Reader) -> Result<Kind, BtfError> {
        let name = r.u32()?;
        let info = r.u32()?;
        let size_or_type = r.u32()?;
        let vlen = info & 0xffff;
        let kind_flag = info >> 31 != 0;
        Ok(match (info >> 24) & 0x1f {
            1 => {
                let encoding = r.u32()? >> 24;
                Kind::Int {
                    name,
                    size: size_or_type,
                    signed: encoding & 1 != 0,
                    bool: encoding & 4 != 0,
                }
            }
            2 => Kind::Ptr { to: size_or_type },
            3 => {
                let elem = r.u32()?;
                let _index = r.u32()?;
                let len = r.u32()?;
                Kind::Array { elem, len }
            }
            kind @ (4 | 5) => {
                let start = self.first_member + self.members.len() as u32;
                for _ in 0..vlen {
                    let name = r.u32()?;
                    let ty = r.u32()?;
                    let offset = r.u32()?;
                    let (bit_offset, bitfield_size) = if kind_flag {
                        (offset & 0xff_ffff, offset >> 24)
                    } else {
                        (offset, 0)
                    };
                    self.members.push(Member {
                        name,
                        ty,
                        bit_offset,
                        bitfield_size,
                    });
                }
                let composite = Composite {
                    name,
                    size: size_or_type,
                    members: (start, self.first_member + self.members.len() as u32),
                };
                if kind == 4 {
                    Kind::Struct(composite)
                } else {
                    Kind::Union(composite)
                }
            }
            kind @ (6 | 19) => {
                let start = self.first_value + self.values.len() as u32;
                for _ in 0..vlen {
                    let name = r.u32()?;
                    let low = r.u32()?;
                    let value = if kind == 19 {
                        u64::from(low) | u64::from(r.u32()?) << 32
                    } else if kind_flag {
                        low as i32 as i64 as u64
                    } else {
                        u64::from(low)
                    };
                    self.values.push(EnumValue { name, value });
                }
                Kind::Enum {
                    name,
                    size: size_or_type,
                    signed: kind_flag,
                    values: (start, self.first_value + self.values.len() as u32),
                }
            }
            7 => Kind::Fwd {
                name,
                union: kind_flag,
            },
            8 => Kind::Typedef {
                name,
                to: size_or_type,
            },
            9 => Kind::Modifier {
                to: size_or_type,
                what: "volatile",
            },
            10 => Kind::Modifier {
                to: size_or_type,
                what: "const",
            },
            11 => Kind::Modifier {
                to: size_or_type,
                what: "restrict",
            },
            12 => Kind::Func {
                name,
                proto: size_or_type,
            },
            13 => {
                let start = self.first_param + self.params.len() as u32;
                for _ in 0..vlen {
                    let name = r.u32()?;
                    let ty = r.u32()?;
                    self.params.push(Param { name, ty });
                }
                Kind::FuncProto {
                    ret: size_or_type,
                    params: (start, self.first_param + self.params.len() as u32),
                }
            }
            14 => {
                r.u32()?;
                Kind::Other
            }
            15 => {
                for _ in 0..vlen * 3 {
                    r.u32()?;
                }
                Kind::Other
            }
            16 => Kind::Float {
                name,
                size: size_or_type,
            },
            17 => {
                r.u32()?;
                Kind::Other
            }
            18 => Kind::Modifier {
                to: size_or_type,
                what: "type tag",
            },
            other => return Err(error(format!("unknown BTF kind {other}"))),
        })
    }

    /// How many types there are, `void` included.
    pub fn len(&self) -> usize {
        self.first_type as usize + self.types.len()
    }

    /// Whether there are no types but `void`.
    pub fn is_empty(&self) -> bool {
        self.len() <= 1
    }

    /// The BTF that this one extends, if this is a kernel module's.
    pub fn base(&self) -> Option<&'static Btf> {
        self.base
    }

    /// The type with this ID. Unknown IDs read as `void`.
    pub fn kind(&self, id: TypeId) -> &Kind {
        match (id.checked_sub(self.first_type), self.base) {
            (Some(own), _) => self.types.get(own as usize).unwrap_or(&Kind::Void),
            (None, Some(base)) => base.kind(id),
            (None, None) => &Kind::Void,
        }
    }

    /// The string at `offset` in the string section, or "" if it is out of
    /// bounds or not UTF-8.
    pub fn name(&self, offset: u32) -> &str {
        let own = match (offset.checked_sub(self.first_string), self.base) {
            (Some(own), _) => own,
            (None, Some(base)) => return base.name(offset),
            (None, None) => return "",
        };
        let Some(rest) = self.strings.get(own as usize..) else {
            return "";
        };
        let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        std::str::from_utf8(&rest[..end]).unwrap_or("")
    }

    /// The members of a struct or union.
    pub fn members(&self, composite: &Composite) -> &[Member] {
        let (start, end) = composite.members;
        match (start.checked_sub(self.first_member), self.base) {
            (Some(own), _) => self
                .members
                .get(own as usize..(end - self.first_member) as usize)
                .unwrap_or(&[]),
            (None, Some(base)) => base.members(composite),
            (None, None) => &[],
        }
    }

    /// The values of an enum. `(start, end)` is the range from its
    /// [`Kind::Enum`].
    pub fn enum_values(&self, (start, end): (u32, u32)) -> &[EnumValue] {
        match (start.checked_sub(self.first_value), self.base) {
            (Some(own), _) => self
                .values
                .get(own as usize..(end - self.first_value) as usize)
                .unwrap_or(&[]),
            (None, Some(base)) => base.enum_values((start, end)),
            (None, None) => &[],
        }
    }

    // The parameters in the range a function prototype gives.
    fn params(&self, (start, end): (u32, u32)) -> &[Param] {
        match (start.checked_sub(self.first_param), self.base) {
            (Some(own), _) => self
                .params
                .get(own as usize..(end - self.first_param) as usize)
                .unwrap_or(&[]),
            (None, Some(base)) => base.params((start, end)),
            (None, None) => &[],
        }
    }

    /// Follows typedefs and modifiers to the type they name.
    pub fn resolve(&self, mut id: TypeId) -> TypeId {
        for _ in 0..MAX_DEPTH {
            match self.kind(id) {
                Kind::Typedef { to, .. } | Kind::Modifier { to, .. } => id = *to,
                _ => return id,
            }
        }
        id
    }

    /// The size of a value of this type in bytes, if it has one.
    pub fn size(&self, id: TypeId) -> Option<u32> {
        self.size_at(id, 0)
    }

    fn size_at(&self, id: TypeId, depth: usize) -> Option<u32> {
        if depth > MAX_DEPTH {
            return None;
        }
        match self.kind(self.resolve(id)) {
            Kind::Int { size, .. } | Kind::Enum { size, .. } | Kind::Float { size, .. } => {
                Some(*size)
            }
            Kind::Ptr { .. } => Some(8),
            Kind::Struct(c) | Kind::Union(c) => Some(c.size),
            Kind::Array { elem, len } => self.size_at(*elem, depth + 1)?.checked_mul(*len),
            _ => None,
        }
    }

    /// The type ID of the struct called `name`. Unlike
    /// [`Btf::pointer_to_struct`], this doesn't need the BTF to have a pointer
    /// to the struct.
    pub fn struct_id(&self, name: &str) -> Option<TypeId> {
        (1..self.len() as TypeId)
            .find(|&id| matches!(self.kind(id), Kind::Struct(c) if self.name(c.name) == name))
    }

    /// A pointer type to the struct called `name`, if the kernel's types
    /// have one.
    pub fn pointer_to_struct(&self, name: &str) -> Option<TypeId> {
        (1..self.len() as TypeId).find(|&id| match self.kind(id) {
            Kind::Ptr { to } => {
                matches!(self.kind(*to), Kind::Struct(c) if self.name(c.name) == name)
            }
            _ => false,
        })
    }

    /// The names of the functions described by this BTF itself, without its
    /// base's, in no particular order.
    pub fn function_names(&self) -> impl Iterator<Item = &str> {
        self.function_index().keys().map(String::as_str)
    }

    fn function_index(&self) -> &HashMap<String, TypeId> {
        self.functions.get_or_init(|| {
            let mut index = HashMap::new();
            for (id, kind) in self.types.iter().enumerate() {
                if let Kind::Func { name, .. } = kind {
                    // Static functions in two files can have the same name.
                    // The first is kept.
                    index
                        .entry(self.name(*name).to_string())
                        .or_insert(self.first_type + id as TypeId);
                }
            }
            index
        })
    }

    /// The type ID of the function called `name`, if it is described by this
    /// BTF itself rather than its base.
    pub fn function_id(&self, name: &str) -> Option<TypeId> {
        self.function_index().get(name).copied()
    }

    /// The name of the function with this type ID, if it is a function's.
    pub fn function_name(&self, id: TypeId) -> Option<&str> {
        match self.kind(id) {
            Kind::Func { name, .. } => Some(self.name(*name)),
            _ => None,
        }
    }

    /// The parameters and return type of the function called `name`, if it is
    /// described by this BTF itself rather than its base.
    pub fn function(&self, name: &str) -> Option<Signature> {
        let id = *self.function_index().get(name)?;
        let Kind::Func { proto, .. } = self.kind(id) else {
            return None;
        };
        self.signature(*proto)
    }

    // The parameters and return type of a function prototype.
    fn signature(&self, proto: TypeId) -> Option<Signature> {
        let Kind::FuncProto { ret, params } = self.kind(proto) else {
            return None;
        };
        let params = self
            .params(*params)
            .iter()
            // BTF represents a trailing `...` as a parameter of type 0.
            .filter(|p| p.ty != 0)
            .map(|p| (self.name(p.name).to_string(), p.ty))
            .collect();
        Some(Signature { params, ret: *ret })
    }

    /// The names of the tracepoints described by this BTF itself, without its
    /// base's, for raw tracepoint probes. They are in no particular order.
    pub fn raw_tracepoint_names(&self) -> impl Iterator<Item = &str> {
        self.raw_tracepoint_index().keys().map(String::as_str)
    }

    fn raw_tracepoint_index(&self) -> &HashMap<String, TypeId> {
        self.raw_tracepoints.get_or_init(|| {
            let mut index = HashMap::new();
            for (id, kind) in self.types.iter().enumerate() {
                if let Kind::Typedef { name, .. } = kind
                    && let Some(name) = self.name(*name).strip_prefix(RAW_TRACEPOINT_PREFIX)
                {
                    index
                        .entry(name.to_string())
                        .or_insert(self.first_type + id as TypeId);
                }
            }
            index
        })
    }

    /// The type ID by which the kernel identifies the tracepoint `name`, if it
    /// is described by this BTF itself rather than its base.
    pub fn raw_tracepoint_id(&self, name: &str) -> Option<TypeId> {
        self.raw_tracepoint_index().get(name).copied()
    }

    /// The arguments of the tracepoint `name`, if it is described by this BTF
    /// itself rather than its base.
    ///
    /// `btf_trace_NAME` is a typedef of a pointer to a function whose
    /// parameters have types but no names. The names come from a function with
    /// the same parameters: `__traceiter_NAME` since Linux 5.10, or
    /// `__bpf_trace_NAME` before that, which only exists for tracepoints that
    /// don't share it with others.
    pub fn raw_tracepoint(&self, name: &str) -> Option<Signature> {
        let pointer = self.resolve(self.raw_tracepoint_id(name)?);
        let Kind::Ptr { to } = self.kind(pointer) else {
            return None;
        };
        let mut signature = self.signature(self.resolve(*to))?;
        for function in ["__traceiter_", "__bpf_trace_"] {
            let named = self.function(&format!("{function}{name}"));
            if let Some(named) = named
                && named.params.len() == signature.params.len()
                && named
                    .params
                    .iter()
                    .zip(&signature.params)
                    .all(|((_, a), (_, b))| self.resolve(*a) == self.resolve(*b))
            {
                signature.params = named.params;
                break;
            }
        }
        // The first parameter is the tracepoint's own data, which isn't passed
        // to programs.
        if signature.params.is_empty() {
            return None;
        }
        signature.params.remove(0);
        Some(signature)
    }

    /// Finds the member `name` of the struct or union `id`, looking inside
    /// anonymous members too, as C does.
    pub fn member(&self, id: TypeId, name: &str) -> Option<FoundMember> {
        let mut visits = MAX_ANONYMOUS;
        self.member_at(id, name, 0, &mut visits)
    }

    fn member_at(
        &self,
        id: TypeId,
        name: &str,
        depth: usize,
        visits: &mut usize,
    ) -> Option<FoundMember> {
        if depth > MAX_DEPTH || *visits == 0 {
            return None;
        }
        *visits -= 1;
        let (Kind::Struct(composite) | Kind::Union(composite)) = self.kind(self.resolve(id)) else {
            return None;
        };
        for member in self.members(composite) {
            if member.name == 0 {
                if let Some(found) = self.member_at(member.ty, name, depth + 1, visits) {
                    return Some(FoundMember {
                        bit_offset: found.bit_offset.checked_add(member.bit_offset)?,
                        ..found
                    });
                }
            } else if self.name(member.name) == name {
                return Some(FoundMember {
                    ty: member.ty,
                    bit_offset: member.bit_offset,
                    bitfield_size: member.bitfield_size,
                });
            }
        }
        None
    }

    /// The type as C would write it, such as `struct file *` or
    /// `unsigned char[16]`.
    pub fn describe(&self, id: TypeId) -> String {
        self.describe_at(id, 0)
    }

    fn describe_at(&self, id: TypeId, depth: usize) -> String {
        if depth > MAX_DEPTH {
            return "...".to_string();
        }
        let named = |prefix: &str, name: u32| {
            let name = self.name(name);
            if name.is_empty() {
                format!("{prefix} (anonymous)")
            } else {
                format!("{prefix} {name}")
            }
        };
        match self.kind(id) {
            Kind::Void => "void".to_string(),
            Kind::Int { name, .. } | Kind::Float { name, .. } | Kind::Typedef { name, .. } => {
                self.name(*name).to_string()
            }
            Kind::Ptr { to } => {
                let inner = self.describe_at(*to, depth + 1);
                if inner.ends_with('*') {
                    format!("{inner}*")
                } else {
                    format!("{inner} *")
                }
            }
            Kind::Array { elem, len } => format!("{}[{len}]", self.describe_at(*elem, depth + 1)),
            Kind::Struct(c) => named("struct", c.name),
            Kind::Union(c) => named("union", c.name),
            Kind::Enum { name, .. } => named("enum", *name),
            Kind::Fwd { name, union } => named(if *union { "union" } else { "struct" }, *name),
            Kind::Modifier { to, what } => match *what {
                "const" | "volatile" => format!("{what} {}", self.describe_at(*to, depth + 1)),
                _ => self.describe_at(*to, depth + 1),
            },
            Kind::Func { name, .. } => self.name(*name).to_string(),
            Kind::FuncProto { .. } => "function".to_string(),
            Kind::Other => "?".to_string(),
        }
    }
}

/// Writes BTF for tests, with a handful of made-up kernel types.
#[cfg(any(test, fuzzing))]
pub mod builder {
    use super::TypeId;

    #[derive(Default)]
    pub struct Builder {
        types: Vec<u8>,
        strings: Vec<u8>,
        count: u32,
        first_string: u32,
    }

    impl Builder {
        pub fn new() -> Builder {
            Builder {
                strings: vec![0],
                ..Builder::default()
            }
        }

        /// Writes split BTF that extends `base`, as a kernel module's does.
        /// Its first string has no NUL before it.
        pub fn split(base: &super::Btf) -> Builder {
            Builder {
                count: base.len() as u32 - 1,
                first_string: base.first_string + base.strings.len() as u32,
                ..Builder::default()
            }
        }

        fn string(&mut self, s: &str) -> u32 {
            if s.is_empty() {
                return 0;
            }
            let at = self.first_string + self.strings.len() as u32;
            self.strings.extend_from_slice(s.as_bytes());
            self.strings.push(0);
            at
        }

        fn record(
            &mut self,
            name: &str,
            kind: u32,
            vlen: u32,
            kind_flag: bool,
            size_or_type: u32,
        ) -> TypeId {
            let name = self.string(name);
            let info = (kind << 24) | vlen | if kind_flag { 1 << 31 } else { 0 };
            for word in [name, info, size_or_type] {
                self.types.extend_from_slice(&word.to_ne_bytes());
            }
            self.count += 1;
            self.count
        }

        fn word(&mut self, word: u32) {
            self.types.extend_from_slice(&word.to_ne_bytes());
        }

        pub fn int(&mut self, name: &str, size: u32, signed: bool) -> TypeId {
            let id = self.record(name, 1, 0, false, size);
            self.word(((signed as u32) << 24) | (size * 8));
            id
        }

        /// The ID that the next type will get, for types that refer to
        /// themselves.
        pub fn next_id(&self) -> TypeId {
            self.count + 1
        }

        pub fn ptr(&mut self, to: TypeId) -> TypeId {
            self.record("", 2, 0, false, to)
        }

        pub fn array(&mut self, elem: TypeId, len: u32) -> TypeId {
            let id = self.record("", 3, 0, false, 0);
            self.word(elem);
            self.word(elem);
            self.word(len);
            id
        }

        pub fn typedef(&mut self, name: &str, to: TypeId) -> TypeId {
            self.record(name, 8, 0, false, to)
        }

        pub fn constant(&mut self, to: TypeId) -> TypeId {
            self.record("", 10, 0, false, to)
        }

        /// A struct, or a union if `union`. Members are (name, type, bit
        /// offset, bitfield size).
        pub fn composite(
            &mut self,
            name: &str,
            size: u32,
            union: bool,
            members: &[(&str, TypeId, u32, u32)],
        ) -> TypeId {
            let bitfields = members.iter().any(|m| m.3 != 0);
            let id = self.record(
                name,
                if union { 5 } else { 4 },
                members.len() as u32,
                bitfields,
                size,
            );
            for &(name, ty, offset, bits) in members {
                let name = self.string(name);
                self.word(name);
                self.word(ty);
                self.word(if bitfields {
                    (bits << 24) | offset
                } else {
                    offset
                });
            }
            id
        }

        /// Reserves an ID for a struct defined later, so structs can point
        /// at each other: returns a forward declaration's ID.
        pub fn fwd(&mut self, name: &str) -> TypeId {
            self.record(name, 7, 0, false, 0)
        }

        pub fn enumeration(&mut self, name: &str, size: u32) -> TypeId {
            self.enum_with(name, size, &[("VALUE", 1)])
        }

        /// An enum with these names and values, signed if any is negative.
        pub fn enum_with(&mut self, name: &str, size: u32, values: &[(&str, i64)]) -> TypeId {
            let signed = values.iter().any(|&(_, v)| v < 0);
            let id = self.record(name, 6, values.len() as u32, signed, size);
            for &(name, value) in values {
                let name = self.string(name);
                self.word(name);
                self.word(value as u32);
            }
            id
        }

        /// A function with these parameters and return type.
        pub fn function(&mut self, name: &str, params: &[(&str, TypeId)], ret: TypeId) -> TypeId {
            let proto = self.prototype(params, ret);
            self.record(name, 12, 1, false, proto)
        }

        fn prototype(&mut self, params: &[(&str, TypeId)], ret: TypeId) -> TypeId {
            let proto = self.record("", 13, params.len() as u32, false, ret);
            for &(name, ty) in params {
                let name = self.string(name);
                self.word(name);
                self.word(ty);
            }
            proto
        }

        /// A tracepoint called `name` as the kernel describes it, with these
        /// parameters after its own data.
        pub fn raw_tracepoint(&mut self, name: &str, params: &[(&str, TypeId)]) {
            let data = self.ptr(0);
            let unnamed = params.iter().map(|(_, ty)| ("", *ty));
            let unnamed: Vec<_> = std::iter::once(("", data)).chain(unnamed).collect();
            let proto = self.prototype(&unnamed, 0);
            let pointer = self.ptr(proto);
            self.typedef(&format!("{}{name}", super::RAW_TRACEPOINT_PREFIX), pointer);
            let params = params.iter().copied();
            let named: Vec<_> = std::iter::once(("__data", data)).chain(params).collect();
            self.function(&format!("__traceiter_{name}"), &named, 0);
        }

        pub fn build(&self) -> Vec<u8> {
            let mut out = Vec::new();
            for word in [0xeb9f_u16 as u32 | (1 << 16), 24] {
                out.extend_from_slice(&word.to_ne_bytes());
            }
            let type_len = self.types.len() as u32;
            for word in [0, type_len, type_len, self.strings.len() as u32] {
                out.extend_from_slice(&word.to_ne_bytes());
            }
            out.extend_from_slice(&self.types);
            out.extend_from_slice(&self.strings);
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::builder::Builder;
    use super::*;

    fn sample() -> (Btf, TypeId, TypeId) {
        let mut b = Builder::new();
        let int = b.int("int", 4, true);
        let uint = b.int("unsigned int", 4, false);
        let char = b.int("char", 1, true);
        let ulong = b.int("long unsigned int", 8, false);
        let size_t = b.typedef("size_t", ulong);
        let comm = b.array(char, 16);
        // struct task { int pid; union { unsigned int a; unsigned int b; };
        //               char comm[16]; unsigned int flag:1; struct task *parent; }
        let task_fwd = b.fwd("task");
        let anon = b.composite("", 4, true, &[("a", uint, 0, 0), ("b", uint, 0, 0)]);
        let parent = b.ptr(task_fwd);
        let task = b.composite(
            "task",
            40,
            false,
            &[
                ("pid", int, 0, 0),
                ("", anon, 32, 0),
                ("comm", comm, 64, 0),
                ("flag", uint, 192, 1),
                ("parent", parent, 256, 0),
            ],
        );
        let const_task = b.constant(task);
        let task_ptr = b.ptr(const_task);
        b.function("do_thing", &[("t", task_ptr), ("len", size_t)], int);
        b.function("noop", &[], 0);
        (Btf::parse(&b.build()).unwrap(), task, task_ptr)
    }

    #[test]
    fn reads_enum_values() {
        let mut b = Builder::new();
        let state = b.enum_with("state", 4, &[("ON", 1), ("OFF", 2)]);
        let sign = b.enum_with("sign", 4, &[("MINUS", -1)]);
        let btf: &'static Btf = Box::leak(Box::new(Btf::parse(&b.build()).unwrap()));
        let mut module = Builder::split(btf);
        let own = module.enum_with("own", 1, &[("X", 7)]);
        let module = Btf::parse_split(&module.build(), btf).unwrap();
        let values = |id| {
            let Kind::Enum { values, .. } = module.kind(id) else {
                panic!("not an enum")
            };
            module
                .enum_values(*values)
                .iter()
                .map(|v| (module.name(v.name).to_string(), v.value))
                .collect::<Vec<_>>()
        };
        assert_eq!(values(state), [("ON".into(), 1), ("OFF".into(), 2)]);
        assert_eq!(values(sign), [("MINUS".into(), u64::MAX)]);
        assert_eq!(values(own), [("X".into(), 7)]);
    }

    #[test]
    fn reads_functions() {
        let (btf, _, task_ptr) = sample();
        let sig = btf.function("do_thing").unwrap();
        assert_eq!(sig.params.len(), 2);
        assert_eq!(sig.params[0], ("t".to_string(), task_ptr));
        assert_eq!(btf.describe(sig.params[0].1), "const struct task *");
        assert_eq!(btf.describe(sig.params[1].1), "size_t");
        assert_eq!(btf.size(sig.params[1].1), Some(8));
        assert_eq!(btf.describe(sig.ret), "int");
        let noop = btf.function("noop").unwrap();
        assert!(noop.params.is_empty());
        assert_eq!(noop.ret, 0);
        assert_eq!(btf.function("missing"), None);
        let mut names: Vec<&str> = btf.function_names().collect();
        names.sort();
        assert_eq!(names, ["do_thing", "noop"]);
    }

    #[test]
    fn reads_split_btf() {
        let (base, task, task_ptr) = sample();
        let base: &'static Btf = Box::leak(Box::new(base));
        let mut b = Builder::split(base);
        let int = 1;
        // struct module_thing { int n; struct task *task; }
        let thing = b.composite(
            "module_thing",
            16,
            false,
            &[("n", int, 0, 0), ("task", task_ptr, 64, 0)],
        );
        let thing_ptr = b.ptr(thing);
        b.function("module_fn", &[("thing", thing_ptr)], int);
        let split = Btf::parse_split(&b.build(), base).unwrap();
        // The struct, its pointer, and the function with its prototype.
        assert_eq!(split.len(), base.len() + 4);
        assert_eq!(split.function_names().collect::<Vec<_>>(), ["module_fn"]);
        assert_eq!(split.function("do_thing"), None);
        let sig = split.function("module_fn").unwrap();
        assert_eq!(split.describe(sig.params[0].1), "struct module_thing *");
        // The module's struct, then through it the base's.
        let found = split.member(thing, "task").unwrap();
        assert_eq!(split.describe(found.ty), "const struct task *");
        let pid = split.member(task, "pid").unwrap();
        assert_eq!(split.describe(pid.ty), "int");
        assert_eq!(split.pointer_to_struct("module_thing"), Some(thing_ptr));
    }

    #[test]
    fn finds_members() {
        let (btf, task, task_ptr) = sample();
        let pid = btf.member(task, "pid").unwrap();
        assert_eq!((pid.bit_offset, btf.describe(pid.ty).as_str()), (0, "int"));
        // Inside the anonymous union.
        let b = btf.member(task, "b").unwrap();
        assert_eq!(b.bit_offset, 32);
        let comm = btf.member(task, "comm").unwrap();
        assert_eq!(btf.describe(comm.ty), "char[16]");
        assert_eq!(btf.size(comm.ty), Some(16));
        let flag = btf.member(task, "flag").unwrap();
        assert_eq!((flag.bit_offset, flag.bitfield_size), (192, 1));
        assert_eq!(btf.member(task, "nope"), None);
        // Through the const pointer's target.
        let Kind::Ptr { to } = btf.kind(task_ptr) else {
            panic!()
        };
        assert_eq!(btf.resolve(*to), task);
        assert!(btf.member(*to, "parent").is_some());
        assert_eq!(btf.size(task), Some(40));
    }

    #[test]
    fn names_what_tracepoints_are_passed() {
        let mut b = builder::Builder::new();
        let int = b.int("int", 4, true);
        let long = b.int("long", 8, true);
        b.raw_tracepoint("named", &[("cpu", int), ("delta", long)]);
        b.raw_tracepoint("empty", &[]);
        // The parameters have no names without the function that provides
        // them, as before Linux 5.10, or when that function's parameters don't
        // match.
        let proto = b.function("unrelated", &[("", int), ("", long)], 0) - 1;
        let pointer = b.ptr(proto);
        b.typedef("btf_trace_unnamed", pointer);
        b.function("__traceiter_unnamed", &[("__data", int), ("other", int)], 0);
        // Not a function, so not a tracepoint we can use.
        b.typedef("btf_trace_wrong", int);
        let btf = Btf::parse(&b.build()).unwrap();
        let params = |name| btf.raw_tracepoint(name).map(|sig| sig.params);
        let owned = |list: &[(&str, TypeId)]| -> Vec<(String, TypeId)> {
            list.iter().map(|(n, t)| (n.to_string(), *t)).collect()
        };
        assert_eq!(
            params("named"),
            Some(owned(&[("cpu", int), ("delta", long)]))
        );
        assert_eq!(params("empty"), Some(Vec::new()));
        assert_eq!(params("unnamed"), Some(owned(&[("", long)])));
        assert_eq!(params("wrong"), None);
        assert_eq!(params("missing"), None);
        let mut names: Vec<_> = btf.raw_tracepoint_names().collect();
        names.sort();
        assert_eq!(names, ["empty", "named", "unnamed", "wrong"]);
    }

    #[test]
    fn refuses_bad_data() {
        assert!(Btf::parse(b"").is_err());
        assert!(Btf::parse(&[0u8; 24]).unwrap_err().0.contains("isn't BTF"));
        let mut b = Builder::new();
        b.int("int", 4, true);
        let mut data = b.build();
        data.truncate(data.len() - 8);
        assert!(Btf::parse(&data).is_err());
        let mut swapped = b.build();
        swapped[..2].copy_from_slice(&MAGIC.swap_bytes().to_ne_bytes());
        assert!(Btf::parse(&swapped).unwrap_err().0.contains("byte order"));
    }

    #[test]
    fn reads_this_kernel() {
        // World-readable on most kernels, but not in the nix build sandbox.
        let Ok(btf) = Btf::vmlinux() else {
            return;
        };
        assert!(btf.len() > 1000);
        let sig = btf
            .function("vfs_read")
            .expect("vfs_read is in every kernel");
        let names: Vec<&str> = sig.params.iter().map(|p| p.0.as_str()).collect();
        assert_eq!(names, ["file", "buf", "count", "pos"]);
        assert_eq!(btf.describe(sig.params[0].1), "struct file *");
        assert_eq!(btf.describe(sig.ret), "ssize_t");
        let Kind::Ptr { to } = btf.kind(sig.params[0].1) else {
            panic!()
        };
        let path = btf.member(*to, "f_path").unwrap();
        assert!(btf.describe(path.ty).ends_with("struct path"));
        assert!(btf.member(path.ty, "dentry").is_some());
    }
}

#[cfg(test)]
mod props {
    use proptest::prelude::*;

    use super::builder::Builder;
    use super::*;

    // A type for the builder to write. References are type IDs that may point
    // anywhere, including at the type itself or past the end.
    #[derive(Debug, Clone)]
    enum Spec {
        Int(u32),
        Ptr(TypeId),
        Array(TypeId, u32),
        Typedef(TypeId),
        Const(TypeId),
        Composite(u32, bool, Vec<(&'static str, TypeId, u32, u32)>),
        Fwd,
        Enum(u32),
        Function(Vec<TypeId>, TypeId),
    }

    const NAMES: [&str; 4] = ["", "a", "f", "x"];

    fn spec(types: u32) -> impl Strategy<Value = Spec> {
        let id = move || 0..types + 3;
        let name = || prop::sample::select(NAMES.to_vec());
        prop_oneof![
            prop::sample::select(vec![0u32, 1, 2, 4, 8, 16, 1 << 20]).prop_map(Spec::Int),
            id().prop_map(Spec::Ptr),
            (id(), prop_oneof![0u32..4, Just(u32::MAX)])
                .prop_map(|(elem, len)| Spec::Array(elem, len)),
            id().prop_map(Spec::Typedef),
            id().prop_map(Spec::Const),
            (
                any::<u32>(),
                any::<bool>(),
                prop::collection::vec((name(), id(), 0u32..1 << 20, 0u32..64), 0..4)
            )
                .prop_map(|(size, union, members)| Spec::Composite(size, union, members)),
            Just(Spec::Fwd),
            any::<u32>().prop_map(Spec::Enum),
            (prop::collection::vec(id(), 0..3), id())
                .prop_map(|(params, ret)| Spec::Function(params, ret)),
        ]
    }

    fn build(specs: &[Spec]) -> Vec<u8> {
        let mut b = Builder::new();
        for (i, spec) in specs.iter().enumerate() {
            let name = NAMES[i % NAMES.len()];
            match spec {
                Spec::Int(size) => b.int(name, *size, i % 2 == 0),
                Spec::Ptr(to) => b.ptr(*to),
                Spec::Array(elem, len) => b.array(*elem, *len),
                Spec::Typedef(to) => b.typedef(name, *to),
                Spec::Const(to) => b.constant(*to),
                Spec::Composite(size, union, members) => b.composite(name, *size, *union, members),
                Spec::Fwd => b.fwd(name),
                Spec::Enum(size) => b.enumeration(name, *size),
                Spec::Function(params, ret) => {
                    let params: Vec<_> = params.iter().map(|&ty| ("p", ty)).collect();
                    b.function(name, &params, *ret)
                }
            };
        }
        b.build()
    }

    fn type_graph() -> impl Strategy<Value = Vec<Spec>> {
        (1u32..12).prop_flat_map(|types| prop::collection::vec(spec(types), types as usize))
    }

    // Looks up everything the checker needs, for every type and a few IDs past
    // the end. No lookup may panic, overflow the stack or run forever,
    // whatever the types refer to.
    fn walk(btf: &Btf) {
        for id in 0..btf.len() as TypeId + 3 {
            let _ = btf.kind(id);
            let _ = btf.size(id);
            assert!(btf.describe(id).len() < 4096);
            for name in NAMES {
                let _ = btf.member(id, name);
            }
            let resolved = btf.resolve(id);
            let _ = btf.size(resolved);
        }
        for name in NAMES {
            let _ = btf.struct_id(name);
            let _ = btf.pointer_to_struct(name);
            let _ = btf.function(name);
        }
        let _ = btf.function_names().count();
    }

    // Two shapes found by the property tests below: an array of itself, which
    // once overflowed the stack, and a struct made of anonymous copies of
    // itself, for which a member lookup once branched at every level.
    #[test]
    fn walks_types_that_contain_themselves() {
        let mut b = Builder::new();
        let array = b.next_id();
        b.array(array, 2);
        let s = b.next_id();
        b.composite(
            "s",
            8,
            false,
            &[("", s, 0, 0), ("", s, 0, 0), ("", s, 0, 0)],
        );
        let btf = Btf::parse(&b.build()).unwrap();
        assert_eq!(btf.size(array), None);
        assert!(btf.member(s, "nope").is_none());
    }

    proptest! {
        #[test]
        fn walks_any_type_graph(specs in type_graph()) {
            walk(&Btf::parse(&build(&specs)).unwrap());
        }

        // BTF with some of its bytes changed is either refused, or parsed into
        // types that are safe to look up.
        #[test]
        fn parses_damaged_btf_or_refuses_it(
            specs in type_graph(),
            damage in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..8),
        ) {
            let mut bytes = build(&specs);
            for (at, byte) in damage {
                let at = at.index(bytes.len());
                bytes[at] = byte;
            }
            if let Ok(btf) = Btf::parse(&bytes) {
                walk(&btf);
            }
        }

        #[test]
        fn refuses_or_parses_any_bytes(bytes in prop::collection::vec(any::<u8>(), 0..128)) {
            if let Ok(btf) = Btf::parse(&bytes) {
                walk(&btf);
            }
        }
    }
}
