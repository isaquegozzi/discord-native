//! Strict parsing of the ISO 8601 / RFC 3339 timestamp subset used by access
//! records.
//!
//! The module is deliberately narrow: no dependencies, no I/O, no allocation.
//! Everything is `std`-only arithmetic over a `&str`, so a caller can reject
//! missing or null fields itself and decide what an unparseable value means
//! (drop the record, fall back, flag it) without this module guessing.
//!
//! `REVIEW.md` records the accepted grammar and the known limitations.

/// Upper bound on accepted input, in bytes.
///
/// The supported shape peaks at 35 bytes
/// (`YYYY-MM-DDTHH:MM:SS.fffffffff+HH:MM`), so this is a cheap early
/// rejection guard rather than a real limit of the grammar.
const MAX_LEN: usize = 40;

/// Longest accepted fractional-second field, i.e. nanosecond resolution.
const MAX_FRACTION_DIGITS: usize = 9;

/// Seconds in one day; the civil-date arithmetic works in whole days.
const SECS_PER_DAY: i64 = 86_400;

/// Accepted year range. The upper bound keeps every intermediate value far
/// inside `i64`; the lower bound is the conventional start of UNIX time.
const MIN_YEAR: u32 = 1970;
const MAX_YEAR: u32 = 9999;

/// Day count of a non-leap year, indexed by `month - 1`.
const DAYS_IN_MONTH: [u32; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

/// Parses `value` as a timestamp and returns UNIX milliseconds since
/// 1970-01-01T00:00:00Z.
///
/// # Supported grammar
///
/// ```text
/// YYYY-MM-DDTHH:MM:SS[.f{1,9}](Z|+HH:MM|-HH:MM)
/// ```
///
/// Every field is fixed width and ASCII. A fractional part is optional but,
/// when present, carries 1 to 9 digits; digits beyond the third are
/// truncated, never rounded. Any other offset spelling (`z`, `+0200`,
/// `+02`, a missing colon) is rejected, as is any trailing character.
///
/// # Returns
///
/// `None` for anything that does not match the grammar exactly, including
/// malformed calendar dates (`2026-02-30`), impossible clock fields
/// (`24:00:00`), leap seconds (`23:59:60`), and out-of-range offsets
/// (`+24:00`).
///
/// # Examples
///
/// ```
/// use discord_native_egui::access_time::timestamp_millis;
///
/// assert_eq!(timestamp_millis("1970-01-01T00:00:00Z"), Some(0));
/// assert_eq!(timestamp_millis("2026-10-16T12:34:56.789Z"), Some(1_792_154_096_789));
/// assert_eq!(timestamp_millis("2026-10-16T12:34:56+02:00"), Some(1_792_146_896_000));
/// assert_eq!(timestamp_millis("2026-02-30T00:00:00Z"), None);
/// ```
pub fn timestamp_millis(value: &str) -> Option<i64> {
    if value.len() > MAX_LEN || !value.is_ascii() {
        return None;
    }
    let b = value.as_bytes();

    // Fixed head `YYYY-MM-DDTHH:MM:SS`; a legal input is at least `...SSZ`.
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let year = digits(b, 0, 4)?;
    let month = digits(b, 5, 2)?;
    let day = digits(b, 8, 2)?;
    let hour = digits(b, 11, 2)?;
    let minute = digits(b, 14, 2)?;
    let second = digits(b, 17, 2)?;

    if !(MIN_YEAR..=MAX_YEAR).contains(&year)
        || !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        // `second > 59` is also what rejects the leap second `23:59:60`.
        || second > 59
    {
        return None;
    }

    // Optional fractional seconds: '.' followed by 1..=9 digits.
    let mut pos = 19;
    let mut fraction_start = 0;
    let mut fraction_len = 0;
    if b.get(pos) == Some(&b'.') {
        pos += 1;
        fraction_start = pos;
        while pos < b.len() && b[pos].is_ascii_digit() {
            pos += 1;
        }
        fraction_len = pos - fraction_start;
        if fraction_len == 0 || fraction_len > MAX_FRACTION_DIGITS {
            return None;
        }
    }
    let sub_millis = fraction_millis(b, fraction_start, fraction_len);

    // The offset must consume the remainder exactly: `Z` or `±HH:MM`.
    let rest = &b[pos..];
    let offset_seconds = if rest.len() == 1 && rest[0] == b'Z' {
        0
    } else if rest.len() == 6 && (rest[0] == b'+' || rest[0] == b'-') && rest[3] == b':' {
        let offset_hour = digits(rest, 1, 2)?;
        let offset_minute = digits(rest, 4, 2)?;
        if offset_hour > 23 || offset_minute > 59 {
            return None;
        }
        let magnitude = i64::from(offset_hour) * 3600 + i64::from(offset_minute) * 60;
        if rest[0] == b'+' {
            magnitude
        } else {
            -magnitude
        }
    } else {
        // Missing offset, malformed offset, or trailing characters.
        return None;
    };

    // Checked throughout: a rejected overflow is a `None`, never a wrap.
    let days = days_from_epoch(i64::from(year), i64::from(month), i64::from(day));
    let seconds = days
        .checked_mul(SECS_PER_DAY)?
        .checked_add(i64::from(hour) * 3600)?
        .checked_add(i64::from(minute) * 60)?
        .checked_add(i64::from(second))?
        .checked_sub(offset_seconds)?;

    seconds
        .checked_mul(1_000)?
        .checked_add(i64::from(sub_millis))
}

/// Reads exactly `count` ASCII digits starting at `start`.
///
/// Returns `None` if the slice is short or any byte is not a digit. The
/// longest field is four digits, so the accumulator cannot overflow.
fn digits(bytes: &[u8], start: usize, count: usize) -> Option<u32> {
    let mut value: u32 = 0;
    for i in start..start + count {
        let byte = *bytes.get(i)?;
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value * 10 + u32::from(byte - b'0');
    }
    Some(value)
}

/// Truncates the `len` fraction digits at `start` to whole milliseconds.
///
/// `bytes[start..start + len]` is already known to be all digits; missing
/// positions below the third digit pad with zero, so `.5`, `.05` and `.005`
/// yield 500, 50 and 5 milliseconds. Anything past the third digit is
/// discarded without rounding. `len == 0` means no fraction at all, in which
/// case `start` is meaningless and must not be read.
fn fraction_millis(bytes: &[u8], start: usize, len: usize) -> u32 {
    if len == 0 {
        return 0;
    }
    let mut millis = 0;
    for i in 0..3 {
        let digit = bytes
            .get(start + i)
            .filter(|b| b.is_ascii_digit())
            .map_or(0, |b| u32::from(b - b'0'));
        millis = millis * 10 + digit;
    }
    millis
}

/// Proleptic Gregorian leap-year rule.
fn is_leap_year(year: u32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

/// Number of days in `month`, or `0` when the month is out of range.
fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1..=12 => DAYS_IN_MONTH[(month - 1) as usize] + u32::from(month == 2 && is_leap_year(year)),
        _ => 0,
    }
}

/// Whole days from 1970-01-01 to `year-month-day`.
///
/// Hinnant's `days_from_civil`, re-based on the UNIX epoch. It is exact over
/// the whole accepted range and free of intermediate overflow.
fn days_from_epoch(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let year_of_era = y - era * 400; // [0, 399]
    let shifted_month = (month + 9) % 12; // March = 0
    let day_of_year = (153 * shifted_month + 2) / 5 + day - 1; // [0, 365]
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

#[cfg(test)]
mod tests {
    use super::timestamp_millis;

    #[test]
    fn accepts_the_epoch_itself() {
        assert_eq!(timestamp_millis("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(timestamp_millis("1970-01-01T00:00:00.000Z"), Some(0));
        // One millisecond later.
        assert_eq!(timestamp_millis("1970-01-01T00:00:00.001Z"), Some(1));
        // 1969 is below the accepted year range.
        assert_eq!(timestamp_millis("1969-12-31T23:59:59Z"), None);
    }

    #[test]
    fn matches_known_2026_and_ceiling_instants() {
        assert_eq!(
            timestamp_millis("2026-01-01T00:00:00Z"),
            Some(1_767_225_600_000)
        );
        assert_eq!(
            timestamp_millis("2026-10-16T00:00:00Z"),
            Some(1_792_108_800_000)
        );
        assert_eq!(
            timestamp_millis("2026-10-16T12:34:56Z"),
            Some(1_792_154_096_000)
        );
        assert_eq!(
            timestamp_millis("2026-10-16T12:34:56.789Z"),
            Some(1_792_154_096_789)
        );
        // Last representable second of the accepted year range.
        assert_eq!(
            timestamp_millis("9999-12-31T23:59:59Z"),
            Some(253_402_300_799_000)
        );
    }

    #[test]
    fn rejects_invalid_calendar_dates() {
        assert_eq!(timestamp_millis("2026-00-10T00:00:00Z"), None);
        assert_eq!(timestamp_millis("2026-13-10T00:00:00Z"), None);
        assert_eq!(timestamp_millis("2026-01-00T00:00:00Z"), None);
        assert_eq!(timestamp_millis("2026-01-32T00:00:00Z"), None);
        assert_eq!(timestamp_millis("2026-04-31T00:00:00Z"), None);
        assert_eq!(timestamp_millis("2026-02-30T00:00:00Z"), None);
        assert_eq!(timestamp_millis("2026-06-31T00:00:00Z"), None);
        // Valid boundaries stay accepted.
        assert!(timestamp_millis("2026-01-31T00:00:00Z").is_some());
        assert!(timestamp_millis("2026-04-30T23:59:59Z").is_some());
    }

    #[test]
    fn accepts_valid_leap_days() {
        assert_eq!(
            timestamp_millis("2024-02-29T12:00:00Z"),
            Some(1_709_208_000_000)
        );
        // Divisible by 400: still a leap year.
        assert_eq!(
            timestamp_millis("2000-02-29T00:00:00Z"),
            Some(951_782_400_000)
        );
        // The leap day is a real instant, so adjacent days must follow it.
        assert_eq!(
            timestamp_millis("2024-03-01T00:00:00Z"),
            Some(1_709_251_200_000)
        );
    }

    #[test]
    fn rejects_invalid_leap_days() {
        assert_eq!(timestamp_millis("2026-02-29T00:00:00Z"), None); // not a leap year
        assert_eq!(timestamp_millis("2023-02-29T12:00:00Z"), None);
        // Divisible by 100 but not by 400.
        assert_eq!(timestamp_millis("2100-02-29T00:00:00Z"), None);
        assert_eq!(timestamp_millis("2000-02-30T00:00:00Z"), None);
    }

    #[test]
    fn applies_offsets_including_across_midnight() {
        assert_eq!(
            timestamp_millis("2026-10-16T12:34:56+02:00"),
            Some(1_792_146_896_000)
        );
        assert_eq!(
            timestamp_millis("2026-10-16T12:34:56-05:30"),
            Some(1_792_173_896_000)
        );
        // Crosses backwards over midnight into 2025.
        assert_eq!(
            timestamp_millis("2026-01-01T00:00:00+01:00"),
            Some(1_767_222_000_000)
        );
        // Crosses forwards over midnight into 2026.
        assert_eq!(
            timestamp_millis("2025-12-31T23:30:00-01:00"),
            Some(1_767_227_400_000)
        );
        // A positive offset at the epoch yields a pre-epoch (negative) result.
        assert_eq!(
            timestamp_millis("1970-01-01T00:00:00+01:00"),
            Some(-3_600_000)
        );
        // Extreme offsets that still satisfy hour <= 23 and minute <= 59,
        // reaching both ends of the representable range.
        assert_eq!(
            timestamp_millis("1970-01-01T00:00:00+23:59"),
            Some(-86_340_000)
        );
        assert_eq!(
            timestamp_millis("9999-12-31T23:59:59.999-23:59"),
            Some(253_402_387_139_999)
        );
    }

    #[test]
    fn truncates_fractional_seconds_to_milliseconds() {
        assert_eq!(timestamp_millis("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(timestamp_millis("1970-01-01T00:00:00.5Z"), Some(500));
        assert_eq!(timestamp_millis("1970-01-01T00:00:00.05Z"), Some(50));
        assert_eq!(timestamp_millis("1970-01-01T00:00:00.005Z"), Some(5));
        assert_eq!(timestamp_millis("1970-01-01T00:00:00.123Z"), Some(123));
        assert_eq!(timestamp_millis("1970-01-01T00:00:00.999Z"), Some(999));
        // Sub-millisecond precision is dropped, not rounded.
        assert_eq!(
            timestamp_millis("1970-01-01T00:00:00.123456789Z"),
            Some(123)
        );
        assert_eq!(timestamp_millis("1970-01-01T00:00:00.000000001Z"), Some(0));
        assert_eq!(
            timestamp_millis("1970-01-01T00:00:00.999999999Z"),
            Some(999)
        );
        // Fractions combine with a non-UTC offset: 00:00:00.25 at +00:30 is
        // 1969-12-31T23:29:59.75Z.
        assert_eq!(
            timestamp_millis("1970-01-01T00:00:00.25+00:30"),
            Some(-1_800_000 + 250)
        );
    }

    #[test]
    fn rejects_malformed_shapes() {
        // Leap second and impossible clock fields.
        assert_eq!(timestamp_millis("2016-12-31T23:59:60Z"), None);
        assert_eq!(timestamp_millis("2026-10-16T24:00:00Z"), None);
        assert_eq!(timestamp_millis("2026-10-16T12:60:00Z"), None);
        assert_eq!(timestamp_millis("2026-10-16T12:00:61Z"), None);
        // Wrong separators, lowercase designators, missing offset.
        assert_eq!(timestamp_millis("2026-10-16T12:34:56z"), None);
        assert_eq!(timestamp_millis("2026-10-16t12:34:56Z"), None);
        assert_eq!(timestamp_millis("2026/10/16T12:34:56Z"), None);
        assert_eq!(timestamp_millis("2026-10-16T12-34-56Z"), None);
        assert_eq!(timestamp_millis("2026-10-16 12:34:56Z"), None);
        assert_eq!(timestamp_millis("2026-10-16T12:34:56"), None);
        assert_eq!(timestamp_millis(""), None);
        // Trailing characters are never ignored.
        assert_eq!(timestamp_millis("2026-10-16T12:34:56Z "), None);
        assert_eq!(timestamp_millis("2026-10-16T12:34:56ZZ"), None);
        assert_eq!(timestamp_millis("2026-10-16T12:34:56Z+02:00"), None);
        assert_eq!(timestamp_millis("2026-10-16T12:34:56Z\n"), None);
        // Fraction must carry 1..=9 digits.
        assert_eq!(timestamp_millis("2026-10-16T12:34:56.Z"), None);
        assert_eq!(timestamp_millis("2026-10-16T12:34:56.+02:00"), None);
        assert_eq!(timestamp_millis("2026-10-16T12:34:56.1234567890Z"), None);
        assert_eq!(timestamp_millis("2026-10-16T12:34:56.12a4Z"), None);
        // Non-numeric or out-of-range year.
        assert_eq!(timestamp_millis("202x-10-16T12:34:56Z"), None);
        assert_eq!(timestamp_millis("abcd-10-16T12:34:56Z"), None);
    }

    #[test]
    fn rejects_invalid_offsets() {
        assert_eq!(timestamp_millis("2026-10-16T12:34:56+24:00"), None);
        assert_eq!(timestamp_millis("2026-10-16T12:34:56-24:00"), None);
        assert_eq!(timestamp_millis("2026-10-16T12:34:56+00:60"), None);
        assert_eq!(timestamp_millis("2026-10-16T12:34:56-23:60"), None);
        assert_eq!(timestamp_millis("2026-10-16T12:34:56+2:00"), None);
        assert_eq!(timestamp_millis("2026-10-16T12:34:56+0200"), None);
        assert_eq!(timestamp_millis("2026-10-16T12:34:56+02"), None);
        assert_eq!(timestamp_millis("2026-10-16T12:34:56+"), None);
        assert_eq!(timestamp_millis("2026-10-16T12:34:56 +02:00"), None);
        // Boundary offsets stay accepted.
        assert_eq!(
            timestamp_millis("2026-10-16T12:34:56+23:59"),
            Some(1_792_154_096_000 - 86_340_000)
        );
        assert_eq!(
            timestamp_millis("2026-10-16T12:34:56-00:00"),
            Some(1_792_154_096_000)
        );
    }

    #[test]
    fn rejects_oversized_and_non_ascii_input() {
        // Longer than the 40-byte guard, even though the shape is otherwise
        // plausible: 19 fixed bytes + '.' + 21 fraction digits + 'Z'.
        let too_long = format!("2026-10-16T12:34:56.{}Z", "0".repeat(21));
        assert_eq!(too_long.len(), 42);
        assert_eq!(timestamp_millis(&too_long), None);
        assert_eq!(timestamp_millis(&"0".repeat(41)), None);
        // Non-ASCII digits must not be accepted as digits.
        assert_eq!(
            timestamp_millis("\u{0662}\u{0660}\u{0662}\u{0666}-10-16T12:34:56Z"),
            None
        );
        // Non-ASCII character inside an otherwise valid shape.
        assert_eq!(timestamp_millis("2026-10-16T12:34:56.\u{00b2}Z"), None);
        // A multi-byte trailing character is still trailing.
        assert_eq!(timestamp_millis("2026-10-16T12:34:56Z\u{2014}"), None);
    }
}
