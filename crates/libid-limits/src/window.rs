//! Fixed-window limits.
//!
//! A window of length `w` starts at a multiple of `w` seconds since the Unix
//! epoch, so every replica computes the same key for a moment, and a count is
//! one upsert of `(client, dimension, window_secs, window_start)`.

use std::{
    fmt,
    str::FromStr,
    time::Duration,
};

/// At most `limit` units per `window`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowLimit {
    pub limit: u64,
    pub window: Duration,
}

/// A set of windows that must all have room, e.g. an hour and a day. Empty is
/// unlimited.
///
/// Parsed from a comma-separated list of `<limit>/<window>`. A limit is a
/// count, with an optional `K`, `M` or `G` suffix (powers of ten), which may
/// carry a `B`: `2M` and `100MB` are both counts. A window is a humantime
/// duration of whole seconds: `30s`, `1m`, `1h`, `24h`.
///
/// ```
/// use libid_limits::WindowLimits;
///
/// let gas: WindowLimits = "2M/1h,15M/24h".parse().unwrap();
/// assert_eq!(gas.0[0].limit, 2_000_000);
/// assert_eq!(gas.to_string(), "2000000/3600s,15000000/86400s");
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WindowLimits(pub Vec<WindowLimit>);

/// One window a moment falls in: `secs` long from `start`, holding `limit`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    /// Its length in seconds, part of its key.
    pub secs: u64,
    /// Its start in Unix seconds, part of its key.
    pub start: u64,
    /// The units it holds.
    pub limit: u64,
}

impl Window {
    /// When the window ends, in Unix seconds: its units no longer count.
    pub fn end(&self) -> u64 {
        self.start.saturating_add(self.secs)
    }

    /// Whether `units` more fit beside the `used` ones.
    pub fn fits(&self, used: u64, units: u64) -> bool {
        used.saturating_add(units) <= self.limit
    }
}

impl FromStr for WindowLimits {
    type Err = String;

    /// Parse a spec; the empty string is unlimited.
    fn from_str(spec: &str) -> Result<Self, Self::Err> {
        let spec = spec.trim();
        if spec.is_empty() {
            return Ok(Self::default());
        }
        let mut out = Vec::new();
        for entry in spec.split(',') {
            let entry = entry.trim();
            let (limit, window) = entry.split_once('/').ok_or_else(|| {
                format!("'{entry}': expected <limit>/<window>, e.g. 10/1m or 2M/1h")
            })?;
            out.push(WindowLimit {
                limit: parse_units(limit.trim())?,
                window: parse_window(window.trim())?,
            });
        }
        out.sort_by_key(|w| w.window);
        Ok(Self(out))
    }
}

impl WindowLimits {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The longest window, how long any count has to be kept.
    pub fn longest(&self) -> Option<Duration> {
        self.0.iter().map(|w| w.window).max()
    }

    /// The smallest limit: more units than this never fit.
    pub fn smallest(&self) -> Option<u64> {
        self.0.iter().map(|w| w.limit).min()
    }

    /// The windows a store keys on: one per length, the tightest limit
    /// winning. Two entries of one length name the same row, and counting
    /// once per entry would charge every unit twice.
    pub fn distinct(&self) -> Vec<WindowLimit> {
        let mut out: Vec<WindowLimit> = Vec::with_capacity(self.0.len());
        for w in &self.0 {
            match out.iter_mut().find(|o| o.window == w.window) {
                Some(o) => o.limit = o.limit.min(w.limit),
                None => out.push(*w),
            }
        }
        out
    }

    /// The windows `now`, in Unix seconds, falls in: one per [`distinct`]
    /// length.
    ///
    /// [`distinct`]: Self::distinct
    pub fn at(&self, now: u64) -> Vec<Window> {
        let window = |w: WindowLimit| {
            let secs = w.window.as_secs().max(1);
            Window {
                secs,
                start: now / secs * secs,
                limit: w.limit,
            }
        };
        self.distinct().into_iter().map(window).collect()
    }
}

impl fmt::Display for WindowLimits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            return write!(f, "unlimited");
        }
        for (i, w) in self.0.iter().enumerate() {
            if i > 0 {
                write!(f, ",")?;
            }
            write!(f, "{}/{}s", w.limit, w.window.as_secs())?;
        }
        Ok(())
    }
}

fn parse_units(s: &str) -> Result<u64, String> {
    let invalid =
        || format!("'{s}': not a count (10), or one with a K, M or G suffix (2M)");
    let digits = s.strip_suffix(['B', 'b']).unwrap_or(s);
    let (digits, scale) = match digits.char_indices().last() {
        Some((i, 'K' | 'k')) => (&digits[..i], 1_000),
        Some((i, 'M' | 'm')) => (&digits[..i], 1_000_000),
        Some((i, 'G' | 'g')) => (&digits[..i], 1_000_000_000),
        _ if digits.len() < s.len() => return Err(invalid()),
        _ => (digits, 1),
    };
    let n = digits.trim().parse::<u64>().map_err(|_| invalid())?;
    let n = n.checked_mul(scale).ok_or_else(invalid)?;
    if n == 0 {
        return Err(format!(
            "'{s}': a limit of 0 admits nothing; omit the window instead"
        ));
    }
    Ok(n)
}

fn parse_window(s: &str) -> Result<Duration, String> {
    let window =
        humantime::parse_duration(s).map_err(|error| format!("'{s}': {error}"))?;
    if window.is_zero() {
        return Err(format!("'{s}': a window of zero length"));
    }
    if window.subsec_nanos() != 0 {
        return Err(format!("'{s}': a window is whole seconds"));
    }
    Ok(window)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(spec: &str) -> WindowLimits {
        spec.parse().unwrap()
    }

    #[test]
    fn a_spec_parses_counts_and_suffixed_counts() {
        let hour = Duration::from_secs(3600);
        let cases = [
            ("10/1m", 10, Duration::from_secs(60)),
            ("100MB/1h", 100_000_000, hour),
            ("2M/1h", 2_000_000, hour),
            ("1KB/1h", 1_000, hour),
            ("3g/1h", 3_000_000_000, hour),
        ];
        for (spec, limit, window) in cases {
            assert_eq!(
                limits(spec).0,
                vec![WindowLimit { limit, window }],
                "{spec}"
            );
        }
    }

    #[test]
    fn an_empty_spec_is_unlimited_and_a_bad_one_says_why() {
        assert!(limits("").is_empty());
        assert!(limits("  ").is_empty());
        let refused = |spec: &str| spec.parse::<WindowLimits>().unwrap_err();
        assert!(refused("10").contains("<limit>/<window>"));
        assert!(refused("10/1").contains("unit"));
        assert!(refused("0/1m").contains("admits nothing"));
        assert!(refused("10/0m").contains("zero"));
        assert!(refused("10/1500ms").contains("whole seconds"));
        for bad in [
            "ten/1m",
            "B/1m",
            "2MM/1m",
            "2X/1m",
            "-1/1m",
            "99999999999G/1m",
        ] {
            assert!(refused(bad).contains("not a count"), "{bad}");
        }
    }

    #[test]
    fn windows_sort_shortest_first_and_print_in_seconds() {
        let w = limits("15M/24h, 2M/1h");
        assert_eq!(w.0[0].window, Duration::from_secs(3600));
        assert_eq!(w.to_string(), "2000000/3600s,15000000/86400s");
        assert_eq!(w.longest(), Some(Duration::from_secs(86400)));
        assert_eq!(w.smallest(), Some(2_000_000));
        assert_eq!(WindowLimits::default().to_string(), "unlimited");
    }

    #[test]
    fn two_limits_on_one_window_count_as_the_tighter_one() {
        let d = limits("10/1m,5/1m,100/1h").distinct();
        assert_eq!(d.len(), 2);
        assert_eq!((d[0].limit, d[1].limit), (5, 100));
    }

    #[test]
    fn a_moment_falls_in_one_fixed_window_of_each_length() {
        let at = limits("10/1m,5/1m,100/1h").at(7_265);
        let minute = Window {
            secs: 60,
            start: 7_260,
            limit: 5,
        };
        let hour = Window {
            secs: 3600,
            start: 7_200,
            limit: 100,
        };
        assert_eq!(at, vec![minute, hour]);
        assert_eq!((minute.end(), hour.end()), (7_320, 10_800));
        assert!(minute.fits(3, 2) && !minute.fits(3, 3));
        assert!(!minute.fits(u64::MAX, 1), "saturates");
    }
}
