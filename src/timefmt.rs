//! `strftime()` formats. The type checker checks them, and the runtime applies
//! them on the traced host, in its local time zone.
//!
//! The conversions are a subset of C's,
//! `%Y %y %m %d %e %H %M %S %j %a %A %b %B %p %z %Z %F %T %D %R %s %%`, plus
//! `%f` for microseconds, which C doesn't have. We format times here instead
//! of using libc's `strftime`, so that an unknown conversion is an error in
//! `check` rather than being printed unchanged.

const DAYS: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];
const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

/// The conversions supported by [`format()`], without the `%`.
const CONVERSIONS: &str = "YymdeHMSjaAbBpzZFTDRsf%";

/// Checks that a format only uses conversions supported by [`format()`].
pub fn check(text: &str) -> Result<(), String> {
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            continue;
        }
        match chars.next() {
            Some(c) if CONVERSIONS.contains(c) => {}
            Some(c) => {
                return Err(format!(
                    "unknown time conversion `%{}`: use %Y %m %d %H %M %S %f and the like",
                    c.escape_debug()
                ));
            }
            None => return Err("the format ends with a lone `%`".to_string()),
        }
    }
    Ok(())
}

/// A moment in local time, split into its parts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Moment {
    pub year: i64,
    /// 1 to 12.
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    pub nanos: u32,
    /// 0 for Sunday.
    pub weekday: u32,
    /// 0 for January 1st.
    pub yearday: u32,
    /// Seconds east of UTC.
    pub offset: i64,
    pub zone: String,
    /// Seconds since the Unix epoch.
    pub epoch: i64,
}

impl Moment {
    /// The local time `ns` nanoseconds after the Unix epoch, or `None` if libc
    /// can't convert it.
    pub fn local(ns: i128) -> Option<Moment> {
        let epoch = i64::try_from(ns.div_euclid(1_000_000_000)).ok()?;
        let nanos = ns.rem_euclid(1_000_000_000) as u32;
        let seconds: libc::time_t = epoch as _;
        // SAFETY: tm is plain data, which localtime_r fills in.
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        // SAFETY: both pointers are valid for the call.
        if unsafe { libc::localtime_r(&seconds, &mut tm) }.is_null() {
            return None;
        }
        let zone = if tm.tm_zone.is_null() {
            String::new()
        } else {
            // SAFETY: localtime_r points tm_zone at a NUL-terminated name
            // that lives as long as the process.
            unsafe { std::ffi::CStr::from_ptr(tm.tm_zone) }
                .to_string_lossy()
                .into_owned()
        };
        Some(Moment {
            year: i64::from(tm.tm_year) + 1900,
            month: tm.tm_mon as u32 + 1,
            day: tm.tm_mday as u32,
            hour: tm.tm_hour as u32,
            minute: tm.tm_min as u32,
            second: tm.tm_sec as u32,
            nanos,
            weekday: tm.tm_wday as u32,
            yearday: tm.tm_yday as u32,
            offset: tm.tm_gmtoff as i64,
            zone,
            epoch,
        })
    }
}

/// Formats `moment` with a format that [`check`] accepted.
pub fn format(text: &str, moment: &Moment) -> String {
    let mut out = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        let Some(conversion) = chars.next() else {
            break;
        };
        let m = moment;
        let piece = match conversion {
            'Y' => m.year.to_string(),
            'y' => format!("{:02}", m.year.rem_euclid(100)),
            'm' => format!("{:02}", m.month),
            'd' => format!("{:02}", m.day),
            'e' => format!("{:2}", m.day),
            'H' => format!("{:02}", m.hour),
            'M' => format!("{:02}", m.minute),
            'S' => format!("{:02}", m.second),
            'f' => format!("{:06}", m.nanos / 1000),
            'j' => format!("{:03}", m.yearday + 1),
            'a' => DAYS[m.weekday as usize % 7][..3].to_string(),
            'A' => DAYS[m.weekday as usize % 7].to_string(),
            'b' => MONTHS[(m.month as usize + 11) % 12][..3].to_string(),
            'B' => MONTHS[(m.month as usize + 11) % 12].to_string(),
            'p' => if m.hour < 12 { "AM" } else { "PM" }.to_string(),
            'z' => {
                let sign = if m.offset < 0 { '-' } else { '+' };
                let minutes = m.offset.abs() / 60;
                format!("{sign}{:02}{:02}", minutes / 60, minutes % 60)
            }
            'Z' => m.zone.clone(),
            'F' => format!("{}-{:02}-{:02}", m.year, m.month, m.day),
            'T' => format!("{:02}:{:02}:{:02}", m.hour, m.minute, m.second),
            'D' => format!("{:02}/{:02}/{:02}", m.month, m.day, m.year.rem_euclid(100)),
            'R' => format!("{:02}:{:02}", m.hour, m.minute),
            's' => m.epoch.to_string(),
            '%' => "%".to_string(),
            // check() refuses any other conversion.
            other => format!("%{other}"),
        };
        out.push_str(&piece);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn moment() -> Moment {
        Moment {
            year: 2026,
            month: 12,
            day: 4,
            hour: 15,
            minute: 7,
            second: 9,
            nanos: 123_456_789,
            weekday: 5,
            yearday: 337,
            offset: -(5 * 3600 + 30 * 60),
            zone: "XST".to_string(),
            epoch: 1_796_414_829,
        }
    }

    #[test]
    fn formats_like_strftime() {
        let m = moment();
        assert_eq!(
            format("%Y-%m-%d %H:%M:%S.%f", &m),
            "2026-12-04 15:07:09.123456"
        );
        assert_eq!(format("%F %T %z %Z", &m), "2026-12-04 15:07:09 -0530 XST");
        assert_eq!(
            format("%a %A %b %B %e %j %p", &m),
            "Fri Friday Dec December  4 338 PM"
        );
        assert_eq!(
            format("%D %R %y %s 100%%", &m),
            "12/04/26 15:07 26 1796414829 100%"
        );
    }

    #[test]
    fn refuses_unknown_conversions() {
        assert!(check("%H:%M:%S.%f").is_ok());
        assert_eq!(
            check("%Q").unwrap_err(),
            "unknown time conversion `%Q`: use %Y %m %d %H %M %S %f and the like"
        );
        assert_eq!(check("50%").unwrap_err(), "the format ends with a lone `%`");
    }

    #[test]
    fn breaks_down_the_epoch() {
        // The epoch and the nanoseconds are the same in every time zone.
        let m = Moment::local(1_500_000_000_250_000_000).unwrap();
        assert_eq!((m.epoch, m.nanos), (1_500_000_000, 250_000_000));
        assert!((1..=12).contains(&m.month) && m.weekday < 7);
    }
}

#[cfg(test)]
mod props {
    use proptest::prelude::*;

    use super::*;

    fn moment() -> impl Strategy<Value = Moment> {
        (
            (
                -5000i64..10_000,
                1u32..=12,
                1u32..=31,
                0u32..24,
                0u32..60,
                0u32..61,
            ),
            (
                0u32..1_000_000_000,
                any::<u32>(),
                0u32..366,
                -50_400i64..=50_400,
            ),
            ("[A-Z]{0,5}", any::<i64>()),
        )
            .prop_map(
                |(
                    (year, month, day, hour, minute, second),
                    (nanos, weekday, yearday, offset),
                    (zone, epoch),
                )| Moment {
                    year,
                    month,
                    day,
                    hour,
                    minute,
                    second,
                    nanos,
                    weekday,
                    yearday,
                    offset,
                    zone,
                    epoch,
                },
            )
    }

    proptest! {
        // A format accepted by `check` can format any moment without
        // panicking. One that it refuses has a `%` without a conversion after
        // it.
        #[test]
        fn formats_what_check_accepts(text in "([a-z :]|%.?){0,10}", moment in moment()) {
            match check(&text) {
                Ok(()) => {
                    format(&text, &moment);
                }
                Err(_) => prop_assert!(text.contains('%')),
            }
        }

        #[test]
        fn doubled_percents_print_as_text(text in any::<String>(), moment in moment()) {
            let format_text = text.replace('%', "%%");
            prop_assert!(check(&format_text).is_ok());
            prop_assert_eq!(format(&format_text, &moment), text);
        }

        // Fixed-width conversions always have the same width, so that columns
        // line up.
        #[test]
        fn fixed_widths(moment in moment()) {
            for (conversion, width) in [("%m", 2), ("%d", 2), ("%e", 2), ("%H", 2), ("%M", 2), ("%S", 2),
                ("%f", 6), ("%j", 3), ("%y", 2), ("%z", 5), ("%T", 8), ("%D", 8), ("%R", 5), ("%a", 3), ("%b", 3), ("%p", 2)] {
                prop_assert_eq!(format(conversion, &moment).len(), width, "{}", conversion);
            }
        }
    }
}
