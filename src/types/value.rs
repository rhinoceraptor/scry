//! The types of values.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Type {
    /// A 64-bit integer. Whether it is signed decides how it is compared,
    /// divided, shifted right and printed.
    Int { signed: bool },
    /// A NUL-padded string of exactly `len` bytes, such as `comm`.
    Str { len: usize },
    /// A stack trace: `kstack`, or `ustack` if `user`. It can only be used in
    /// a map key. In the kernel it takes 8 bytes for the ID of the stack in
    /// the stack map, and a user stack takes another 8 for the process ID.
    /// Userspace names the frames when it reads the map.
    Stack { user: bool, frames: Frames },
    /// An integer in the kernel that userspace shows as text, such as a user
    /// ID shown as the name of the user. It can be used in a map key or as a
    /// `%s` argument of `printf`.
    Formatted(Formatted),
    /// A user address and its process ID, shown as a symbol.
    UserSymbol,
    /// The strings from an array of pointers, such as the `argv` of `execve`,
    /// from `join()`. It has [`JOIN_ARGS`] slots of [`JOIN_ARG_LEN`] bytes,
    /// and userspace joins the strings with spaces. It can only be used as a
    /// `%s` argument of `printf`.
    Joined,
    /// `len` bytes, including any NULs. These are from `buf()`, which are
    /// printed with `%r`, or if `address` is set, a network address that is
    /// shown as text. That is 4 or 16 bytes from `ntop()` of an array, or 6
    /// from `macaddr()`. It can be used in a map key or as an argument of
    /// `printf`.
    Bytes { len: usize, address: bool },
    /// A length that is only known when the probe runs, followed by at most
    /// `max` bytes, padded with zeros.
    Prefix { max: usize },
    /// `(a, b, ...)`, a group of integers and strings. They are laid out one
    /// after another, like the parts of a map key. The element types are
    /// interned by [`Type::tuple`], so that `Type` can be `Copy`.
    Tuple(&'static [Type]),
}

/// How many of a stack's frames are kept, and how they are shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frames {
    /// The most frames to keep, starting at the innermost.
    pub depth: u8,
    pub style: FrameStyle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameStyle {
    /// As in `vfs_read+0x1f`, with the module or file if there is one.
    Named,
    /// In the format of `perf script`: the address, then the name and the
    /// file.
    Perf,
    /// Only the address.
    Raw,
}

impl Frames {
    /// The most frames that a stack can have, which is the kernel's default
    /// limit (`PERF_MAX_STACK_DEPTH`).
    pub const MAX_DEPTH: u8 = 127;

    /// The frames of a plain `kstack` or `ustack`.
    pub const ALL: Frames = Frames {
        depth: Frames::MAX_DEPTH,
        style: FrameStyle::Named,
    };

    // Returns the arguments that select these frames, such as `(perf, 3)`.
    fn arguments(self) -> String {
        let style = match self.style {
            FrameStyle::Named => None,
            FrameStyle::Perf => Some("perf".to_string()),
            FrameStyle::Raw => Some("raw".to_string()),
        };
        let depth = (self.depth != Frames::MAX_DEPTH).then(|| self.depth.to_string());
        match (style, depth) {
            (None, None) => String::new(),
            (Some(only), None) | (None, Some(only)) => format!("({only})"),
            (Some(style), Some(depth)) => format!("({style}, {depth})"),
        }
    }
}

/// The most elements that a tuple can have.
pub const MAX_TUPLE_LEN: usize = 8;

/// The size of a MAC address in bytes.
pub const MAC_LEN: usize = 6;

/// The most bytes that `buf()` can read.
pub const MAX_BUF_LEN: usize = 64;

/// How many strings `join()` reads, followed by the most bytes it reads of
/// each.
pub const JOIN_ARGS: usize = 16;

pub const JOIN_ARG_LEN: usize = 64;

/// How to show a [`Type::Formatted`] integer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Formatted {
    /// The number of a system call in the native ABI of the traced machine.
    Syscall,
    /// The name of a user, from its ID: `username`.
    User,
    /// An IPv4 address in network byte order, as the kernel stores it:
    /// `ntop(x)`.
    Ipv4,
    /// A time from `nsecs`, formatted by `strftime()` with the format at this
    /// index in [`TypedScript::time_formats`][super::TypedScript::time_formats].
    Time { format: u32 },
    /// The name of a value of a kernel enum, from [`TypedScript::enums`][super::TypedScript::enums] at
    /// this index.
    Enum { names: u32 },
    /// The symbol at a kernel address: `ksym(x)`.
    KernelSymbol,
    /// The meaning of an error number, which can also be negative:
    /// `strerror(x)`.
    Error,
    /// The name of a signal, from its number: `signal_name(x)`.
    Signal,
    /// The path of a cgroup v2, from its ID: `cgroup_path(x)`.
    Cgroup,
}

/// The values of a kernel enum, with their names. The values of a signed enum
/// are sign-extended, like those loaded in a probe.
pub type EnumNames = Vec<(u64, String)>;

impl Type {
    pub const I64: Type = Type::Int { signed: true };
    pub const U64: Type = Type::Int { signed: false };
    pub const KSTACK: Type = Type::Stack {
        user: false,
        frames: Frames::ALL,
    };
    pub const USTACK: Type = Type::Stack {
        user: true,
        frames: Frames::ALL,
    };

    /// A short name for listings, such as `int`, `uint` or `string[16]`.
    pub fn name(self) -> String {
        match self {
            Type::Int { signed: true } => "int".to_string(),
            Type::Int { signed: false } => "uint".to_string(),
            Type::Str { len } => format!("string[{len}]"),
            Type::Stack { user, frames } => {
                let name = if user { "ustack" } else { "kstack" };
                format!("{name}{}", frames.arguments())
            }
            Type::UserSymbol => "usym".to_string(),
            Type::Formatted(Formatted::Syscall) => "syscall".to_string(),
            Type::Formatted(Formatted::User) => "username".to_string(),
            Type::Formatted(Formatted::Error) => "strerror".to_string(),
            Type::Formatted(Formatted::Signal) => "signal_name".to_string(),
            Type::Formatted(Formatted::Cgroup) => "cgroup_path".to_string(),
            Type::Bytes {
                len: MAC_LEN,
                address: true,
            } => "macaddr".to_string(),
            Type::Formatted(Formatted::Ipv4) | Type::Bytes { address: true, .. } => {
                "ntop".to_string()
            }
            Type::Bytes { address: false, .. } | Type::Prefix { .. } => "buf".to_string(),
            Type::Formatted(Formatted::Time { .. }) => "strftime".to_string(),
            Type::Formatted(Formatted::Enum { .. }) => "enum".to_string(),
            Type::Formatted(Formatted::KernelSymbol) => "ksym".to_string(),
            Type::Joined => "join".to_string(),
            Type::Tuple(elements) => {
                let names: Vec<String> = elements.iter().map(|e| e.name()).collect();
                format!("({})", names.join(", "))
            }
        }
    }

    /// Returns the tuple type with these elements. Each distinct list of
    /// elements is kept until the process exits, so the memory this takes only
    /// depends on how many tuple types there are in the scripts being checked.
    pub fn tuple(elements: &[Type]) -> Type {
        static TUPLES: std::sync::Mutex<Vec<&'static [Type]>> = std::sync::Mutex::new(Vec::new());
        let mut tuples = TUPLES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(&found) = tuples.iter().find(|&&t| t == elements) {
            return Type::Tuple(found);
        }
        let kept: &'static [Type] = Box::leak(elements.to_vec().into_boxed_slice());
        tuples.push(kept);
        Type::Tuple(kept)
    }

    /// The size in bytes of a value of this type in a key, record, variable or
    /// map value. This is always a multiple of 8, so that integers stay
    /// aligned.
    pub fn size(self) -> u32 {
        match self {
            Type::Int { .. } | Type::Stack { user: false, .. } | Type::Formatted(_) => 8,
            Type::Joined => (JOIN_ARGS * JOIN_ARG_LEN) as u32,
            Type::Prefix { max } => 8 + (max as u32).next_multiple_of(8),
            Type::Str { len } | Type::Bytes { len, .. } => (len as u32).next_multiple_of(8),
            // These have the hash of a stack or an address, followed by the
            // process ID.
            Type::Stack { user: true, .. } | Type::UserSymbol => 16,
            Type::Tuple(elements) => elements.iter().map(|e| e.size()).sum(),
        }
    }

    /// Returns the type that can hold values of both `self` and `other`, for a
    /// variable or map that is assigned in several places. An integer is
    /// signed if either type is, a string has the longer length, and the
    /// elements of a tuple are widened one by one. Returns `None` if there is
    /// no such type.
    pub fn widen(self, other: Type) -> Option<Type> {
        match (self, other) {
            (Type::Int { signed: a }, Type::Int { signed: b }) => {
                Some(Type::Int { signed: a || b })
            }
            (Type::Str { len: a }, Type::Str { len: b }) => Some(Type::Str { len: a.max(b) }),
            (Type::Tuple(a), Type::Tuple(b)) if a.len() == b.len() => {
                let elements = a
                    .iter()
                    .zip(b)
                    .map(|(a, b)| a.widen(*b))
                    .collect::<Option<Vec<_>>>()?;
                Some(Type::tuple(&elements))
            }
            _ => None,
        }
    }

    /// A description for error messages, such as "an integer".
    pub fn describe(self) -> String {
        match self {
            Type::Int { .. } => "an integer".to_string(),
            Type::Str { len } => format!("a string of up to {len} bytes"),
            Type::Stack { user, frames } => {
                let what = if user {
                    "a user stack"
                } else {
                    "a kernel stack"
                };
                match frames.arguments() {
                    plain if plain.is_empty() => what.to_string(),
                    arguments => format!("{what} `{arguments}`"),
                }
            }
            Type::UserSymbol => "a user symbol".to_string(),
            Type::Formatted(Formatted::Syscall) => "a syscall name".to_string(),
            Type::Formatted(Formatted::User) => "a user name".to_string(),
            Type::Formatted(Formatted::Ipv4) => "an IP address".to_string(),
            Type::Formatted(Formatted::Time { .. }) => "a formatted time".to_string(),
            Type::Formatted(Formatted::Enum { .. }) => "an enum's name".to_string(),
            Type::Formatted(Formatted::KernelSymbol) => "a kernel symbol".to_string(),
            Type::Joined => "joined strings".to_string(),
            Type::Formatted(Formatted::Error) => "an error's meaning".to_string(),
            Type::Formatted(Formatted::Signal) => "a signal's name".to_string(),
            Type::Formatted(Formatted::Cgroup) => "a cgroup's path".to_string(),
            Type::Bytes {
                len: MAC_LEN,
                address: true,
            } => "a MAC address".to_string(),
            Type::Bytes { address: true, .. } => "an IP address".to_string(),
            Type::Prefix { max } => format!("a buffer of up to {max} bytes"),
            Type::Bytes { len, .. } => format!("a buffer of {len} bytes"),
            Type::Tuple(_) => format!("a tuple {}", self.name()),
        }
    }

    pub fn is_int(self) -> bool {
        matches!(self, Type::Int { .. })
    }

    pub fn is_signed(self) -> bool {
        self == Type::I64
    }

    // Returns the type that can hold values of both `self` and `other`, if
    // there is one. If one integer is signed and the other isn't, the result
    // is signed.
    pub(super) fn unify(self, other: Type) -> Option<Type> {
        match (self, other) {
            (Type::Int { signed: a }, Type::Int { signed: b }) => {
                Some(Type::Int { signed: a || b })
            }
            (a, b) if a == b => Some(a),
            _ => None,
        }
    }
}
