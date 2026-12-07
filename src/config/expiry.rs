//! The moment a peer stops being served.

use std::fmt;
use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use toml::value::{Datetime, Offset};

const SECONDS_PER_DAY: u64 = 86_400;

/// The moment after which a server no longer serves a peer.
///
/// It is a point in time, not a time of day somewhere: in a configuration
/// it is written with its offset from UTC, `2026-12-08T14:00:00Z`, and it
/// prints that way.
///
/// Nothing here reads a clock. Whoever asks whether the moment has passed
/// says what time it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Expiry(u64);

/// Why some text is not a moment an [`Expiry`] can hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpiryError(String);

impl fmt::Display for ExpiryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for ExpiryError {}

/// Days from 1970-01-01 to the given date of the Gregorian calendar.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    // Years run from March, so the leap day is the last day of one.
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let day_of_year = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;

    era * 146_097 + day_of_era - 719_468
}

/// The date that many days after 1970-01-01: year, month, day.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let days = days + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);

    (year, month, day)
}

impl Expiry {
    /// The moment `seconds` after the start of 1970, UTC.
    pub const fn from_unix(seconds: u64) -> Self {
        Self(seconds)
    }

    /// Seconds from the start of 1970, UTC, to the moment.
    pub const fn unix(self) -> u64 {
        self.0
    }

    /// The moment `lifetime` after `now`, to the second.
    pub fn after(now: SystemTime, lifetime: Duration) -> Self {
        let since = now.duration_since(UNIX_EPOCH).unwrap_or_default();

        Self(since.as_secs().saturating_add(lifetime.as_secs()))
    }

    /// How long from `now` until the moment; `None` once it has come.
    pub fn remaining(self, now: SystemTime) -> Option<Duration> {
        let now = now.duration_since(UNIX_EPOCH).unwrap_or_default();

        Duration::from_secs(self.0)
            .checked_sub(now)
            .filter(|left| !left.is_zero())
    }

    /// Whether the moment has come, at `now`.
    pub fn has_passed(self, now: SystemTime) -> bool {
        self.remaining(now).is_none()
    }

    /// The moment a date and time in a configuration file names.
    ///
    /// It must be complete: a date, a time, and an offset from UTC, so
    /// that it means the same wherever the file is read.
    pub fn from_datetime(datetime: &Datetime) -> Result<Self, ExpiryError> {
        let refuse = |reason: &str| {
            ExpiryError(format!(
                "{datetime} {reason}; write a date, a time and Z for UTC, such as \
                 2026-12-08T14:00:00Z"
            ))
        };
        let (Some(date), Some(time)) = (datetime.date, datetime.time) else {
            return Err(refuse("is not a date with a time"));
        };
        let Some(offset) = datetime.offset else {
            return Err(refuse("does not say which time zone it is in"));
        };
        let (year, month, day) = (
            i64::from(date.year),
            i64::from(date.month),
            i64::from(date.day),
        );
        let days = days_from_civil(year, month, day);

        if civil_from_days(days) != (year, month, day) {
            return Err(refuse("is not a day of the calendar"));
        }

        let offset_minutes = match offset {
            Offset::Z => 0,
            Offset::Custom { minutes } => i64::from(minutes),
        };
        let seconds = days * 86_400
            + i64::from(time.hour) * 3_600
            + i64::from(time.minute) * 60
            + i64::from(time.second.unwrap_or(0))
            - offset_minutes * 60;

        u64::try_from(seconds)
            .map(Self)
            .map_err(|_| refuse("is before 1970"))
    }
}

impl fmt::Display for Expiry {
    /// The moment in UTC, in the form a configuration file takes:
    /// `2026-12-08T14:00:00Z`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // A count of days this small always fits.
        let days = i64::try_from(self.0 / SECONDS_PER_DAY).unwrap_or(i64::MAX);
        let (year, month, day) = civil_from_days(days);
        let second_of_day = self.0 % SECONDS_PER_DAY;

        write!(
            formatter,
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
            second_of_day / 3_600,
            second_of_day / 60 % 60,
            second_of_day % 60
        )
    }
}

impl Serialize for Expiry {
    /// As text, the way it prints.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Expiry {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

impl FromStr for Expiry {
    type Err = ExpiryError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let datetime: Datetime = text.parse().map_err(|_| {
            ExpiryError(format!(
                "{text:?} is not a date and time such as 2026-12-08T14:00:00Z"
            ))
        })?;

        Self::from_datetime(&datetime)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    #[test]
    fn known_moments_are_written_and_read_alike() {
        for (seconds, text) in [
            (0, "1970-01-01T00:00:00Z"),
            (951_782_399, "2000-02-28T23:59:59Z"),
            (951_782_400, "2000-02-29T00:00:00Z"),
            (1_709_251_199, "2024-02-29T23:59:59Z"),
            (1_709_251_200, "2024-03-01T00:00:00Z"),
            (1_796_738_400, "2026-12-08T14:00:00Z"),
            (4_102_444_800, "2100-01-01T00:00:00Z"),
            (4_107_542_399, "2100-02-28T23:59:59Z"),
            (4_107_542_400, "2100-03-01T00:00:00Z"),
            (253_402_300_799, "9999-12-31T23:59:59Z"),
        ] {
            let expiry = Expiry::from_unix(seconds);

            assert_eq!(expiry.to_string(), text);
            assert_eq!(text.parse::<Expiry>().unwrap(), expiry, "{text}");
            assert_eq!(expiry.unix(), seconds);
        }
    }

    #[test]
    fn every_day_of_four_centuries_survives_the_round_trip() {
        let mut previous = civil_from_days(-1);

        for days in 0..146_097 * 2 {
            let (year, month, day) = civil_from_days(days);

            assert_eq!(days_from_civil(year, month, day), days);
            assert!((1..=12).contains(&month) && (1..=31).contains(&day));
            assert!((year, month, day) > previous, "days only go forward");
            previous = (year, month, day);
        }
    }

    #[test]
    fn an_offset_moves_the_moment_and_not_the_meaning() {
        let utc: Expiry = "2026-12-08T14:00:00Z".parse().unwrap();

        assert_eq!("2026-12-08T19:30:00+05:30".parse::<Expiry>().unwrap(), utc);
        assert_eq!("2026-12-08T06:00:00-08:00".parse::<Expiry>().unwrap(), utc);
        assert_eq!("2026-12-08 14:00:00Z".parse::<Expiry>().unwrap(), utc);
        // Fractions of a second are dropped.
        assert_eq!("2026-12-08T14:00:00.75Z".parse::<Expiry>().unwrap(), utc);
    }

    #[test]
    fn a_moment_that_could_be_misread_is_refused_with_the_form_to_use() {
        for (text, reason) in [
            ("2026-12-08", "is not a date with a time"),
            ("14:00:00", "is not a date with a time"),
            ("2026-12-08T14:00:00", "does not say which time zone"),
            ("1969-12-31T23:59:59Z", "is before 1970"),
            ("1970-01-01T00:00:00+01:00", "is before 1970"),
            ("tomorrow", "is not a date and time"),
        ] {
            let error = text.parse::<Expiry>().unwrap_err().to_string();

            assert!(error.contains(reason), "{text}: {error}");
            assert!(error.contains("2026-12-08T14:00:00Z"), "{error}");
        }
    }

    #[test]
    fn it_travels_as_the_text_it_prints() {
        let expiry = Expiry::from_unix(1_796_738_400);
        let json = serde_json::to_string(&expiry).unwrap();

        assert_eq!(json, "\"2026-12-08T14:00:00Z\"");
        assert_eq!(serde_json::from_str::<Expiry>(&json).unwrap(), expiry);
        assert!(serde_json::from_str::<Expiry>("\"2026-12-08\"").is_err());
        assert!(serde_json::from_str::<Expiry>("1796738400").is_err());
    }

    #[test]
    fn a_day_the_calendar_does_not_have_is_refused() {
        for text in ["2026-02-30T00:00:00Z", "2025-02-29T00:00:00Z"] {
            assert!(text.parse::<Expiry>().is_err(), "{text}");
        }
    }

    #[test]
    fn the_moment_itself_is_already_too_late() {
        let expiry = Expiry::after(at(1_000), Duration::from_secs(60));

        assert_eq!(expiry.unix(), 1_060);
        assert_eq!(expiry.remaining(at(1_000)), Some(Duration::from_secs(60)));
        assert_eq!(expiry.remaining(at(1_059)), Some(Duration::from_secs(1)));
        assert!(!expiry.has_passed(at(1_059)));
        assert_eq!(expiry.remaining(at(1_060)), None);
        assert!(expiry.has_passed(at(1_060)));
        assert!(expiry.has_passed(at(5_000)));
    }

    #[test]
    fn part_of_a_second_does_not_shorten_the_wait_below_what_is_left() {
        let now = UNIX_EPOCH + Duration::from_millis(1_000_500);
        let expiry = Expiry::from_unix(1_001);

        assert_eq!(expiry.remaining(now), Some(Duration::from_millis(500)));
        assert_eq!(
            Expiry::after(now, Duration::from_secs(10)).unix(),
            1_010,
            "counted from the whole second"
        );
    }
}
