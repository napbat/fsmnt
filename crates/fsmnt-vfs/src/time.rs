//! Conversions between the timestamps of a filesystem and of the host.

use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Utc};

/// Convert a timestamp for the operating system. A missing one becomes the
/// Unix epoch.
#[must_use]
pub fn to_system_time(time: Option<DateTime<Utc>>) -> SystemTime {
    time.map_or(UNIX_EPOCH, SystemTime::from)
}

/// Convert a timestamp from the operating system.
///
/// Returns `None` for a time that [`DateTime`] cannot hold. A program can ask
/// for any time, so this must not panic.
#[must_use]
pub fn from_system_time(time: SystemTime) -> Option<DateTime<Utc>> {
    let (seconds, nanos) = match time.duration_since(UNIX_EPOCH) {
        Ok(after) => (i64::try_from(after.as_secs()).ok()?, after.subsec_nanos()),
        Err(error) => {
            let before = error.duration();
            let seconds = i64::try_from(before.as_secs()).ok()?.checked_neg()?;
            match before.subsec_nanos() {
                0 => (seconds, 0),
                nanos => (seconds.checked_sub(1)?, 1_000_000_000 - nanos),
            }
        }
    };
    DateTime::from_timestamp(seconds, nanos)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn times_around_the_epoch_survive_a_round_trip() {
        for millis in [0, 1500, -1500, -2000, -11_644_473_600_000] {
            let time = DateTime::from_timestamp_millis(millis);
            assert_eq!(from_system_time(to_system_time(time)), time, "{millis} ms");
        }
    }

    #[test]
    fn a_time_out_of_range_is_none() {
        let far = UNIX_EPOCH.checked_add(Duration::from_secs(1 << 43));
        assert_eq!(far.and_then(from_system_time), None);
    }
}
