// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Times that come again, as cron writes them.

/// A minute of a day, as people where the gateway is call it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Minute {
    /// 0 to 59.
    pub minute: u32,
    /// 0 to 23.
    pub hour: u32,
    /// 1 to 31.
    pub day: u32,
    /// 1 to 12.
    pub month: u32,
    /// 0 to 6, from Sunday.
    pub weekday: u32,
}

/// Which minutes: a bit for each value of a field.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Cron {
    minute: u64,
    hour: u64,
    day: u64,
    month: u64,
    weekday: u64,
    /// Whether the day of the month or that of the week is enough.
    is_either: bool,
}

const MONTHS: [&str; 12] = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
const WEEKDAYS: [&str; 7] = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];

/// The values of a field between the smallest and the largest it can have.
fn field(text: &str, (least, most): (u32, u32), names: &[&str]) -> Option<u64> {
    let number = |text: &str| {
        let named = names.iter().zip(least..).find(|(name, _)| text.eq_ignore_ascii_case(name)).map(|(_, n)| n);
        let is_number = (1..=2).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_digit());
        named.or_else(|| text.parse().ok().filter(|_| is_number)).filter(|n| (least..=most).contains(n))
    };
    text.split(',').try_fold(0, |bits, part| {
        let (range, step) = part.split_once('/').map_or((part, None), |(range, step)| (range, Some(step)));
        let step = step.map_or(Some(1), |step| step.parse::<u32>().ok().filter(|n| (1..=most).contains(n)))?;
        let (from, to) = match range.split_once('-') {
            _ if range == "*" => (least, most),
            Some((from, to)) => (number(from)?, number(to)?),
            // `5/15` is from the fifth on.
            None => (number(range)?, if part.contains('/') { most } else { number(range)? }),
        };
        let steps = (from..=to).step_by(usize::try_from(step).ok()?);
        (from <= to).then(|| steps.fold(bits, |bits, n| bits | 1 << n))
    })
}

impl Cron {
    /// Reads one such as `30 2 * * mon`, or a name such as `@daily`.
    pub fn read(text: &str) -> Option<Self> {
        let text = match text.trim() {
            "@yearly" | "@annually" => "0 0 1 1 *",
            "@monthly" => "0 0 1 * *",
            "@weekly" => "0 0 * * 0",
            "@daily" | "@midnight" => "0 0 * * *",
            "@hourly" => "0 * * * *",
            text => text,
        };
        let fields: Vec<&str> = text.split_whitespace().collect();
        let [minute, hour, day, month, weekday] = fields[..] else { return None };
        let weekdays = field(weekday, (0, 7), &WEEKDAYS)?;
        Some(Self {
            minute: field(minute, (0, 59), &[])?,
            hour: field(hour, (0, 23), &[])?,
            day: field(day, (1, 31), &[])?,
            month: field(month, (1, 12), &MONTHS)?,
            // Sunday is 0 and 7.
            weekday: (weekdays | weekdays >> 7) & 0x7f,
            is_either: !day.starts_with('*') && !weekday.starts_with('*'),
        })
    }

    /// Whether it is now.
    pub fn is_at(&self, now: Minute) -> bool {
        let has = |bits: u64, n: u32| bits.checked_shr(n).is_some_and(|bits| bits & 1 == 1);
        let (day, weekday) = (has(self.day, now.day), has(self.weekday, now.weekday));
        let is_day = if self.is_either { day || weekday } else { day && weekday };
        is_day && has(self.minute, now.minute) && has(self.hour, now.hour) && has(self.month, now.month)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// On Friday the first of January.
    fn at(hour: u32, minute: u32) -> Minute {
        Minute { minute, hour, day: 1, month: 1, weekday: 5 }
    }

    #[test]
    fn a_time_is_when_every_field_says_so() {
        let is_at = |text: &str, now| Cron::read(text).map(|cron| cron.is_at(now));
        for (text, hour, minute, expected) in [
            ("0 2 * * *", 2, 0, true),
            ("0 2 * * *", 2, 1, false),
            ("0 2 * * *", 3, 0, false),
            ("*/15 * * * *", 7, 45, true),
            ("*/15 * * * *", 7, 50, false),
            ("5/20 * * * *", 7, 45, true),
            ("5/20 * * * *", 7, 0, false),
            ("10-20/5,40 1-3 * * *", 3, 15, true),
            ("10-20/5,40 1-3 * * *", 3, 40, true),
            ("10-20/5,40 1-3 * * *", 3, 25, false),
            ("0 0 * JAN Fri", 0, 0, true),
            ("0 0 * feb *", 0, 0, false),
            ("0 0 1 * mon", 0, 0, true),
            ("0 0 2 * fri", 0, 0, true),
            ("0 0 2 * mon", 0, 0, false),
            ("0 0 2 * *", 0, 0, false),
            ("@monthly", 0, 0, true),
            ("@weekly", 0, 0, false),
            ("@hourly", 9, 0, true),
        ] {
            assert_eq!(is_at(text, at(hour, minute)), Some(expected), "{text}");
        }
        let sunday = Minute { weekday: 0, ..at(0, 0) };
        assert_eq!((is_at("0 0 * * 7", sunday), is_at("0 0 * * 0", sunday)), (Some(true), Some(true)));
    }

    #[test]
    fn what_is_no_time_is_refused() {
        for bad in
            ["", "0 2 * *", "0 2 * * * *", "60 * * * *", "* 24 * * *", "* * 0 * *", "* * * 13 *", "* * * * 8", "5-1 * * * *"]
        {
            assert_eq!(Cron::read(bad), None, "{bad}");
        }
        for bad in
            ["*/0 * * * *", "-1 * * * *", "+1 * * * *", "1, * * * *", "a * * * *", "@every 1h", "nightly", "99999999999 * * * *"]
        {
            assert_eq!(Cron::read(bad), None, "{bad}");
        }
    }
}
