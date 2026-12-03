use chrono::{DateTime, Datelike, FixedOffset, Local, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Utc};
use chrono_tz::Tz;
use std::str::FromStr;

pub const DEFAULT_RESET_TIMEZONE: &str = "Asia/Shanghai";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResetTimeZone {
    Fixed(FixedOffset),
    Iana(Tz),
    Local,
}

fn beijing_offset() -> FixedOffset {
    FixedOffset::east_opt(8 * 60 * 60).expect("valid UTC+8 offset")
}

/// Validates and loads an IANA timezone name (equivalent to Go `time.LoadLocation` with `time/tzdata`).
pub fn load_timezone(name: &str) -> Result<ResetTimeZone, String> {
    if name == "Local" {
        return Ok(ResetTimeZone::Local);
    }
    if name.is_empty() || name == "UTC" {
        return Ok(ResetTimeZone::Iana(Tz::UTC));
    }
    Tz::from_str(name)
        .map(ResetTimeZone::Iana)
        .map_err(|_| format!("unknown time zone {name}"))
}

/// Returns the previous reset instant at Beijing midnight (00:00:00 Asia/Shanghai).
pub fn get_last_reset_date(reset_day: i32, current_date: DateTime<Utc>) -> DateTime<Utc> {
    get_last_reset_instant(reset_day, "", "", current_date)
}

/// Computes the previous traffic reset instant for the given reset day, clock, and timezone.
/// Empty clock or timezone defaults to `00:00:00` in `Asia/Shanghai`.
pub fn get_last_reset_instant(
    reset_day: i32,
    clock: &str,
    timezone: &str,
    current_date: DateTime<Utc>,
) -> DateTime<Utc> {
    if !(1..=31).contains(&reset_day) {
        return current_date;
    }
    let (hour, minute, second) = parse_reset_clock(clock).unwrap_or((0, 0, 0));
    let loc = reset_location(timezone);
    let (year, month) = local_year_month(current_date, loc);
    let this = actual_reset_instant(year, month, reset_day as u32, hour, minute, second, loc);
    if current_date >= this {
        return this;
    }
    let (prev_year, prev_month) = if month == 1 {
        (year - 1, 12)
    } else {
        (year, month - 1)
    };
    actual_reset_instant(prev_year, prev_month, reset_day as u32, hour, minute, second, loc)
}

pub fn parse_reset_clock(value: &str) -> Result<(u32, u32, u32), String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok((0, 0, 0));
    }
    let parts: Vec<&str> = value.split(':').collect();
    if parts.len() != 2 && parts.len() != 3 {
        return Err("invalid clock".to_string());
    }
    let hour = scan_int(parts[0])?;
    let minute = scan_int(parts[1])?;
    let second = if parts.len() == 3 {
        scan_int(parts[2])?
    } else {
        0
    };
    if !(0..=23).contains(&hour) || !(0..=59).contains(&minute) || !(0..=59).contains(&second) {
        return Err("clock out of range".to_string());
    }
    Ok((hour as u32, minute as u32, second as u32))
}

fn scan_int(part: &str) -> Result<i32, String> {
    let trimmed = part.trim();
    if trimmed.is_empty() {
        return Err("invalid clock".to_string());
    }
    trimmed.parse::<i32>().map_err(|e| e.to_string())
}

pub fn reset_location(name: &str) -> ResetTimeZone {
    let name = name.trim();
    if name.is_empty()
        || name == DEFAULT_RESET_TIMEZONE
        || name == "Asia/Chongqing"
        || name == "PRC"
    {
        return ResetTimeZone::Fixed(beijing_offset());
    }
    load_timezone(name).unwrap_or_else(|_| ResetTimeZone::Fixed(beijing_offset()))
}

fn local_year_month(dt: DateTime<Utc>, loc: ResetTimeZone) -> (i32, u32) {
    match loc {
        ResetTimeZone::Fixed(off) => {
            let l = dt.with_timezone(&off);
            (l.year(), l.month())
        }
        ResetTimeZone::Iana(tz) => {
            let l = dt.with_timezone(&tz);
            (l.year(), l.month())
        }
        ResetTimeZone::Local => {
            let l = dt.with_timezone(&Local);
            (l.year(), l.month())
        }
    }
}

fn days_in_month(year: i32, month: u32) -> u32 {
    let (next_year, next_month) = if month == 12 {
        (year + 1, 1)
    } else {
        (year, month + 1)
    };
    NaiveDate::from_ymd_opt(next_year, next_month, 1)
        .expect("valid next month")
        .pred_opt()
        .expect("valid prev day")
        .day()
}

fn actual_reset_instant(
    year: i32,
    month: u32,
    reset_day: u32,
    hour: u32,
    minute: u32,
    second: u32,
    loc: ResetTimeZone,
) -> DateTime<Utc> {
    let day = reset_day.min(days_in_month(year, month));
    let date = NaiveDate::from_ymd_opt(year, month, day).expect("valid date");
    let time = NaiveTime::from_hms_opt(hour, minute, second).expect("valid time");
    let naive = NaiveDateTime::new(date, time);
    match loc {
        ResetTimeZone::Fixed(off) => off
            .from_local_datetime(&naive)
            .single()
            .expect("fixed offset is unambiguous")
            .with_timezone(&Utc),
        ResetTimeZone::Iana(tz) => resolve_local_datetime(&tz, naive),
        ResetTimeZone::Local => resolve_local_datetime(&Local, naive),
    }
}

fn resolve_local_datetime<T: TimeZone>(tz: &T, naive: NaiveDateTime) -> DateTime<Utc> {
    match tz.from_local_datetime(&naive) {
        chrono::LocalResult::Single(dt) => dt.with_timezone(&Utc),
        chrono::LocalResult::Ambiguous(first, _) => first.with_timezone(&Utc),
        chrono::LocalResult::None => {
            // DST spring-forward gap: advance by 1 hour to match wall-clock resolution.
            let shifted = naive + chrono::Duration::hours(1);
            tz.from_local_datetime(&shifted)
                .earliest()
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|| Utc.from_utc_datetime(&naive))
        }
    }
}
