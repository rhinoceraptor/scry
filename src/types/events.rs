//! Events the kernel or the CPU counts, for `software:EVENT` and
//! `hardware:EVENT` probes: the block runs once for every so many of them,
//! on each CPU.

use super::*;

/// Who counts an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventKind {
    /// The kernel.
    Software,
    /// The CPU, in its performance monitoring unit.
    Hardware,
}

impl EventKind {
    pub fn name(self) -> &'static str {
        match self {
            EventKind::Software => "software",
            EventKind::Hardware => "hardware",
        }
    }

    pub fn from_name(name: &str) -> Option<EventKind> {
        [EventKind::Software, EventKind::Hardware]
            .into_iter()
            .find(|c| c.name() == name)
    }

    /// The kernel's number for this type of perf event.
    pub fn perf_type(self) -> u32 {
        match self {
            EventKind::Hardware => 0,
            EventKind::Software => 1,
        }
    }

    /// The events it counts.
    pub fn events(self) -> &'static [Event] {
        match self {
            EventKind::Software => SOFTWARE,
            EventKind::Hardware => HARDWARE,
        }
    }
}

/// An event that is counted.
#[derive(Debug, PartialEq, Eq)]
pub struct Event {
    /// Its name, as `perf list` has it.
    pub name: &'static str,
    /// Another name for it.
    pub alias: Option<&'static str>,
    /// The kernel's number for it, among events of its type.
    pub id: u64,
    /// How many of them make the probe fire, unless the script says.
    pub period: u64,
    /// Whether it counts nanoseconds on a CPU, rather than things that
    /// happen, so its period has the bounds of a profile probe's.
    pub clock: bool,
}

const fn event(name: &'static str, alias: Option<&'static str>, id: u64, period: u64) -> Event {
    Event {
        name,
        alias,
        id,
        period,
        clock: false,
    }
}

const fn clock(name: &'static str, alias: Option<&'static str>, id: u64) -> Event {
    Event {
        name,
        alias,
        id,
        period: MIN_CLOCK_PERIOD,
        clock: true,
    }
}

// Numbers from `enum perf_sw_ids`. Events that are rare, or that a script
// wants every one of, fire the probe each time.
const SOFTWARE: &[Event] = &[
    clock("cpu-clock", Some("cpu"), 0),
    clock("task-clock", None, 1),
    event("page-faults", Some("faults"), 2, 100),
    event("context-switches", Some("cs"), 3, 1000),
    event("cpu-migrations", Some("migrations"), 4, 1),
    event("minor-faults", None, 5, 100),
    event("major-faults", None, 6, 1),
    event("alignment-faults", None, 7, 1),
    event("emulation-faults", None, 8, 1),
    event("cgroup-switches", None, 11, 1000),
];

// Numbers from `enum perf_hw_id`.
const HARDWARE: &[Event] = &[
    event("cpu-cycles", Some("cycles"), 0, 1_000_000),
    event("instructions", None, 1, 1_000_000),
    event("cache-references", None, 2, 1_000_000),
    event("cache-misses", None, 3, 1_000_000),
    event("branch-instructions", Some("branches"), 4, 100_000),
    event("branch-misses", None, 5, 100_000),
    event("bus-cycles", None, 6, 100_000),
    event(
        "stalled-cycles-frontend",
        Some("frontend-stalls"),
        7,
        1_000_000,
    ),
    event(
        "stalled-cycles-backend",
        Some("backend-stalls"),
        8,
        1_000_000,
    ),
    event("ref-cycles", None, 9, 1_000_000),
];

/// The shortest period of a clock, in nanoseconds: [`MAX_PROFILE_HZ`].
const MIN_CLOCK_PERIOD: u64 = 1_000_000_000 / MAX_PROFILE_HZ;
/// The longest, an hour, as for a profile probe.
const MAX_CLOCK_PERIOD: u64 = 3_600_000_000_000;

/// A period this many times shorter than an event's usual one is worth a
/// warning.
const BUSY_FACTOR: u64 = 10;

impl Event {
    /// Whether a probe firing once every `period` events could slow the
    /// host down.
    pub fn is_busy(&self, period: u64) -> bool {
        !self.clock && period <= self.period / BUSY_FACTOR
    }
}

/// The event and period of `software:EVENT[:N]` or `hardware:EVENT[:N]`.
pub(super) fn parse(
    kind: EventKind,
    probe: &ast::Probe,
) -> Result<(&'static Event, u64), Diagnostic> {
    let kind_name = kind.name();
    let invalid = |message: String| Diagnostic::new(Code::InvalidProbe, probe.span, message);
    let (name, count) = match probe.parts.as_slice() {
        [_, name] => (name, None),
        [_, name, count] => (name, Some(count)),
        _ => {
            let example = match kind {
                EventKind::Software => "software:page-faults:100",
                EventKind::Hardware => "hardware:cache-misses:1000000",
            };
            return Err(invalid(format!(
                "`{}` isn't a valid {kind_name} probe",
                probe.parts.join(":")
            ))
            .with_note(format!("a {kind_name} probe looks like {example}")));
        }
    };
    let events = kind.events();
    let Some(event) = events
        .iter()
        .find(|e| e.name == name || e.alias == Some(name.as_str()))
    else {
        let names: Vec<&str> = events.iter().map(|e| e.name).collect();
        return Err(Diagnostic::new(
            Code::ProbeNotFound,
            probe.span,
            format!("there is no {kind_name} event `{name}`"),
        )
        .with_note(format!("the {kind_name} events are {}", names.join(", "))));
    };
    let Some(count) = count else {
        return Ok((event, event.period));
    };
    let period: u64 = count
        .parse()
        .map_err(|_| invalid(format!("`{count}` isn't a whole number")))?;
    if event.clock && !(MIN_CLOCK_PERIOD..=MAX_CLOCK_PERIOD).contains(&period) {
        return Err(invalid(format!(
            "`{}` counts nanoseconds, so its period must be between {MIN_CLOCK_PERIOD} (1ms) and {MAX_CLOCK_PERIOD} (1h)",
            event.name
        )));
    }
    // The kernel keeps a period in 63 bits.
    if period == 0 || i64::try_from(period).is_err() {
        return Err(invalid(format!(
            "a probe can't fire once every {period} events"
        )));
    }
    Ok((event, period))
}
