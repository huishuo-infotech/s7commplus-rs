//! Strongly-typed Siemens PLC tag value codec (`S7TagValue`) with full nanosecond precision.
//!
//! Decodes and encodes all standard Siemens S7-1200/1500 `Softdatatype`s:
//! `BOOL`, `BBOOL`, `BYTE`, `SINT`, `USINT`, `WORD`, `INT`, `UINT`, `DWORD`, `DINT`, `UDINT`,
//! `LWORD`, `LINT`, `ULINT`, `REAL`, `LREAL`, `CHAR`, `WCHAR`, `STRING`, `WSTRING`,
//! `DATE`, `TIMEOFDAY`, `TIME`, `S5TIME`, `DATEANDTIME`, `LTIME`, `LTOD`, `LDT`, `DTL`,
//! and system handle types (`HW_*`, `OB_*`, `CONN_*`).

use crate::browse::softdatatype_name;
use crate::consts::softdatatype as sdt;

/// Proleptic Gregorian calendar date (used by `DATE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct S7Date {
    pub year: i32,
    pub month: u8,
    pub day: u8,
}

/// Timezone-naive PLC date and time with nanosecond precision (`DATE_AND_TIME`, `LDT`, `DTL`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct S7DateTime {
    pub year: i32,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub nanosecond: u32,
}

/// High-level typed Siemens PLC value decoded from / encoded for a symbolic tag.
#[derive(Debug, Clone, PartialEq)]
pub enum S7TagValue {
    Bool(bool),
    Int(i128),
    Float(f64),
    Char(char),
    String(String),
    Date(S7Date),
    /// Signed nanoseconds (`TIME`, `LTIME`, `S5TIME`).
    DurationNs(i64),
    /// Nanoseconds since midnight (`TIME_OF_DAY`, `LTOD`).
    TimeOfDayNs(u64),
    DateTime(S7DateTime),
    Raw(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueError {
    Type(String),
    Range(String),
}

impl std::fmt::Display for ValueError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Type(m) | Self::Range(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for ValueError {}

const STRING_MAX: u32 = 254;
const WSTRING_MAX: u32 = 16_382;
const MS_PER_DAY: u64 = 86_400_000;
const NS_PER_DAY: u64 = 86_400_000_000_000;
const NS_PER_MS: i64 = 1_000_000;
const DAYS_1990: i64 = 7305;
const DATE_MAX_DAYS: i64 = 65_378;
const S5_BASES_MS: [i64; 4] = [10, 100, 1000, 10_000];

fn int_format(code: u8) -> Option<(usize, bool)> {
    Some(match code {
        sdt::BYTE | sdt::USINT | 200 => (1, false),
        sdt::SINT => (1, true),
        sdt::WORD | sdt::UINT | 144..=156 | 168..=170 | 173..=175 | 208..=210 => (2, false),
        sdt::INT | 160..=164 | 192 | 193 | 195..=197 => (2, true),
        sdt::DWORD | sdt::UDINT | 128..=130 | 134 | 171 | 201 => (4, false),
        sdt::DINT => (4, true),
        sdt::LWORD | sdt::ULINT => (8, false),
        sdt::LINT => (8, true),
        _ => return None,
    })
}

fn be_unsigned(raw: &[u8]) -> u64 {
    raw.iter().fold(0, |acc, b| (acc << 8) | u64::from(*b))
}

fn be_signed(raw: &[u8]) -> i64 {
    let shift = 64 - 8 * raw.len() as u32;
    ((be_unsigned(raw) << shift) as i64) >> shift
}

fn from_bcd(byte: u8) -> Option<u8> {
    let (hi, lo) = (byte >> 4, byte & 0x0F);
    (hi <= 9 && lo <= 9).then_some(hi * 10 + lo)
}

fn to_bcd(value: u32) -> u8 {
    (((value / 10) << 4) | (value % 10)) as u8
}

/// Days since 1970-01-01 (Howard Hinnant's civil calendar algorithm).
pub fn days_from_civil(year: i32, month: u8, day: u8) -> i64 {
    let y = i64::from(year) - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Proleptic Gregorian date `days` after 1970-01-01.
pub fn civil_from_days(days: i64) -> S7Date {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u8;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u8;
    S7Date {
        year: (yoe + era * 400 + i64::from(month <= 2)) as i32,
        month,
        day,
    }
}

fn valid_date(year: i32, month: u8, day: u8) -> bool {
    if !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let dim = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    day <= dim[usize::from(month - 1)]
}

impl S7DateTime {
    pub fn is_valid(&self) -> bool {
        valid_date(self.year, self.month, self.day)
            && self.hour < 24
            && self.minute < 60
            && self.second < 60
            && self.nanosecond < 1_000_000_000
    }

    pub fn unix_nanos(&self) -> Option<i64> {
        let secs = days_from_civil(self.year, self.month, self.day) * 86_400
            + i64::from(self.hour) * 3600
            + i64::from(self.minute) * 60
            + i64::from(self.second);
        secs.checked_mul(1_000_000_000)?
            .checked_add(i64::from(self.nanosecond))
    }

    pub fn from_unix_nanos(nanos: i64) -> Self {
        let secs = nanos.div_euclid(1_000_000_000);
        let date = civil_from_days(secs.div_euclid(86_400));
        let of_day = secs.rem_euclid(86_400);
        Self {
            year: date.year,
            month: date.month,
            day: date.day,
            hour: (of_day / 3600) as u8,
            minute: ((of_day / 60) % 60) as u8,
            second: (of_day % 60) as u8,
            nanosecond: nanos.rem_euclid(1_000_000_000) as u32,
        }
    }

    /// 1 = Sunday .. 7 = Saturday (Siemens PLC convention).
    pub fn weekday(&self) -> u8 {
        ((days_from_civil(self.year, self.month, self.day) + 4).rem_euclid(7) + 1) as u8
    }

    pub fn format_iso8601(&self) -> String {
        if self.nanosecond == 0 {
            format!(
                "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
                self.year, self.month, self.day, self.hour, self.minute, self.second
            )
        } else {
            format!(
                "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:09}",
                self.year,
                self.month,
                self.day,
                self.hour,
                self.minute,
                self.second,
                self.nanosecond
            )
        }
    }
}

impl S7Date {
    pub fn format_iso8601(&self) -> String {
        format!("{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

fn decode_latin1(raw: &[u8]) -> String {
    raw.iter().map(|&b| char::from(b)).collect()
}

fn decode_utf16be(raw: &[u8]) -> Option<String> {
    if raw.len() % 2 != 0 {
        return None;
    }
    let units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    char::decode_utf16(units)
        .collect::<Result<String, _>>()
        .ok()
}

fn decode_typed(code: u8, raw: &[u8]) -> Option<S7TagValue> {
    if code == sdt::BOOL || code == sdt::BBOOL {
        return (raw.len() == 1).then(|| S7TagValue::Bool(raw[0] != 0));
    }
    if let Some((size, signed)) = int_format(code) {
        if raw.len() != size {
            return None;
        }
        return Some(S7TagValue::Int(if signed {
            i128::from(be_signed(raw))
        } else {
            i128::from(be_unsigned(raw))
        }));
    }
    let n = raw.len();
    match code {
        sdt::REAL if n == 4 => Some(S7TagValue::Float(f64::from(f32::from_bits(
            be_unsigned(raw) as u32,
        )))),
        sdt::LREAL if n == 8 => Some(S7TagValue::Float(f64::from_bits(be_unsigned(raw)))),
        sdt::CHAR if n == 1 => Some(S7TagValue::Char(char::from(raw[0]))),
        sdt::WCHAR if n == 2 => decode_utf16be(raw)
            .and_then(|s| s.chars().next())
            .map(S7TagValue::Char),
        sdt::STRING => {
            let max_len = *raw.first()?;
            let cur_len = *raw.get(1)?;
            if u32::from(max_len) > STRING_MAX || cur_len > max_len || 2 + usize::from(cur_len) > n
            {
                return None;
            }
            Some(S7TagValue::String(decode_latin1(
                &raw[2..2 + usize::from(cur_len)],
            )))
        }
        sdt::WSTRING => {
            if n < 4 {
                return None;
            }
            let max_len = u32::from(u16::from_be_bytes([raw[0], raw[1]]));
            let cur_len = usize::from(u16::from_be_bytes([raw[2], raw[3]]));
            if max_len > WSTRING_MAX || cur_len as u32 > max_len || 4 + 2 * cur_len > n {
                return None;
            }
            decode_utf16be(&raw[4..4 + 2 * cur_len]).map(S7TagValue::String)
        }
        sdt::DATE if n == 2 => {
            let days = be_unsigned(raw) as i64;
            (days <= DATE_MAX_DAYS).then(|| S7TagValue::Date(civil_from_days(DAYS_1990 + days)))
        }
        sdt::TIME if n == 4 => Some(S7TagValue::DurationNs(be_signed(raw) * NS_PER_MS)),
        sdt::LTIME if n == 8 => Some(S7TagValue::DurationNs(be_signed(raw))),
        sdt::TIMEOFDAY if n == 4 => {
            let ms = be_unsigned(raw);
            (ms < MS_PER_DAY).then(|| S7TagValue::TimeOfDayNs(ms * 1_000_000))
        }
        sdt::LTOD if n == 8 => {
            let ns = be_unsigned(raw);
            (ns < NS_PER_DAY).then_some(S7TagValue::TimeOfDayNs(ns))
        }
        sdt::LDT if n == 8 => {
            let ns = be_signed(raw);
            (ns >= 0).then(|| S7TagValue::DateTime(S7DateTime::from_unix_nanos(ns)))
        }
        sdt::DATEANDTIME if n == 8 => {
            let mut fields = [0u8; 6];
            for (field, byte) in fields.iter_mut().zip(raw) {
                *field = from_bcd(*byte)?;
            }
            if (raw[7] >> 4) > 9 {
                return None;
            }
            let ms = u32::from(from_bcd(raw[6])?) * 10 + u32::from(raw[7] >> 4);
            let year = i32::from(fields[0]) + if fields[0] >= 90 { 1900 } else { 2000 };
            let dt = S7DateTime {
                year,
                month: fields[1],
                day: fields[2],
                hour: fields[3],
                minute: fields[4],
                second: fields[5],
                nanosecond: ms * 1_000_000,
            };
            dt.is_valid().then_some(S7TagValue::DateTime(dt))
        }
        sdt::DTL if n == 12 => {
            let dt = S7DateTime {
                year: i32::from(u16::from_be_bytes([raw[0], raw[1]])),
                month: raw[2],
                day: raw[3],
                hour: raw[5],
                minute: raw[6],
                second: raw[7],
                nanosecond: u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]),
            };
            dt.is_valid().then_some(S7TagValue::DateTime(dt))
        }
        sdt::S5TIME if n == 2 => {
            let word = be_unsigned(raw) as u16;
            let base = S5_BASES_MS[usize::from((word >> 12) & 0x3)];
            let count = i64::from(from_bcd(((word >> 8) & 0x0F) as u8)?) * 100
                + i64::from(from_bcd((word & 0xFF) as u8)?);
            Some(S7TagValue::DurationNs(count * base * NS_PER_MS))
        }
        _ => None,
    }
}

/// Decode raw big-endian PLC bytes according to `softdatatype` (falls back to `S7TagValue::Raw`).
pub fn decode_tag_value(softdatatype: u8, raw: &[u8]) -> S7TagValue {
    decode_typed(softdatatype, raw).unwrap_or_else(|| S7TagValue::Raw(raw.to_vec()))
}

fn pack_int(value: i128, size: usize, signed: bool, name: &str) -> Result<Vec<u8>, ValueError> {
    let bits = 8 * size as u32;
    let fits = if signed {
        let limit = 1i128 << (bits - 1);
        (-limit..limit).contains(&value)
    } else {
        (0..(1i128 << bits)).contains(&value)
    };
    if !fits {
        return Err(ValueError::Range(format!("{value} does not fit {name}")));
    }
    Ok((value as u64).to_be_bytes()[8 - size..].to_vec())
}

/// Encode an `S7TagValue` into raw big-endian PLC bytes for `softdatatype`.
///
/// `string_length` is the declared max length for `STRING` (`1..=254`) or `WSTRING` (`1..=16382`);
/// if `0` is passed for `STRING`/`WSTRING`, defaults to `254`.
pub fn encode_tag_value(
    softdatatype: u8,
    value: &S7TagValue,
    string_length: u32,
) -> Result<Vec<u8>, ValueError> {
    let name = softdatatype_name(softdatatype);
    if softdatatype == sdt::BOOL || softdatatype == sdt::BBOOL {
        return match value {
            S7TagValue::Bool(b) => Ok(vec![u8::from(*b)]),
            S7TagValue::Int(v @ (0 | 1)) => Ok(vec![*v as u8]),
            S7TagValue::Int(v) => Err(ValueError::Range(format!(
                "{name} takes bool or 0/1, got {v}"
            ))),
            other => Err(ValueError::Type(format!(
                "{name} takes bool, got {other:?}"
            ))),
        };
    }
    if let Some((size, signed)) = int_format(softdatatype) {
        return match value {
            S7TagValue::Int(v) => pack_int(*v, size, signed, name),
            other => Err(ValueError::Type(format!(
                "{name} takes integer, got {other:?}"
            ))),
        };
    }
    match softdatatype {
        sdt::REAL | sdt::LREAL => {
            let v = match value {
                S7TagValue::Float(f) => *f,
                S7TagValue::Int(i) => *i as f64,
                other => {
                    return Err(ValueError::Type(format!(
                        "{name} takes float, got {other:?}"
                    )))
                }
            };
            if softdatatype == sdt::LREAL {
                Ok(v.to_bits().to_be_bytes().to_vec())
            } else {
                if v.is_finite() && v.abs() > f64::from(f32::MAX) {
                    return Err(ValueError::Range(format!("{v} overflows REAL")));
                }
                Ok((v as f32).to_bits().to_be_bytes().to_vec())
            }
        }
        sdt::CHAR => {
            let ch = match value {
                S7TagValue::Char(c) => *c,
                S7TagValue::String(s) if s.chars().count() == 1 => s.chars().next().unwrap(),
                other => {
                    return Err(ValueError::Type(format!(
                        "CHAR takes single char, got {other:?}"
                    )))
                }
            };
            let code = u32::from(ch);
            if code > 0xFF {
                return Err(ValueError::Range(format!("CHAR `{ch}` is not Latin-1")));
            }
            Ok(vec![code as u8])
        }
        sdt::WCHAR => {
            let ch = match value {
                S7TagValue::Char(c) => *c,
                S7TagValue::String(s) if s.chars().count() == 1 => s.chars().next().unwrap(),
                other => {
                    return Err(ValueError::Type(format!(
                        "WCHAR takes single char, got {other:?}"
                    )))
                }
            };
            let mut units = [0u16; 2];
            let encoded = ch.encode_utf16(&mut units);
            if encoded.len() != 1 {
                return Err(ValueError::Range(format!(
                    "WCHAR `{ch}` requires a UTF-16 surrogate pair"
                )));
            }
            Ok(encoded[0].to_be_bytes().to_vec())
        }
        sdt::STRING => {
            let S7TagValue::String(s) = value else {
                return Err(ValueError::Type(format!(
                    "STRING takes String, got {value:?}"
                )));
            };
            let max_len = if string_length == 0 {
                STRING_MAX
            } else {
                string_length.min(STRING_MAX)
            };
            let mut latin = Vec::with_capacity(s.len());
            for ch in s.chars() {
                let code = u32::from(ch);
                if code > 0xFF {
                    return Err(ValueError::Range(format!(
                        "STRING character `{ch}` is outside Latin-1"
                    )));
                }
                latin.push(code as u8);
            }
            if latin.len() > max_len as usize {
                return Err(ValueError::Range(format!(
                    "STRING length {} exceeds declared max {}",
                    latin.len(),
                    max_len
                )));
            }
            // Hardware requirement: send full `[max_len, cur_len, chars..., 0-padding]` array!
            let mut out = vec![0u8; 2 + max_len as usize];
            out[0] = max_len as u8;
            out[1] = latin.len() as u8;
            out[2..2 + latin.len()].copy_from_slice(&latin);
            Ok(out)
        }
        sdt::WSTRING => {
            let S7TagValue::String(s) = value else {
                return Err(ValueError::Type(format!(
                    "WSTRING takes String, got {value:?}"
                )));
            };
            let max_len = if string_length == 0 {
                STRING_MAX
            } else {
                string_length.min(WSTRING_MAX)
            };
            let units: Vec<u16> = s.encode_utf16().collect();
            if units.len() > max_len as usize {
                return Err(ValueError::Range(format!(
                    "WSTRING length {} exceeds declared max {}",
                    units.len(),
                    max_len
                )));
            }
            let mut out = vec![0u8; 4 + 2 * max_len as usize];
            out[0..2].copy_from_slice(&(max_len as u16).to_be_bytes());
            out[2..4].copy_from_slice(&(units.len() as u16).to_be_bytes());
            for (i, u) in units.iter().enumerate() {
                out[4 + 2 * i..6 + 2 * i].copy_from_slice(&u.to_be_bytes());
            }
            Ok(out)
        }
        sdt::DATE => {
            let S7TagValue::Date(d) = value else {
                return Err(ValueError::Type(format!(
                    "DATE takes S7Date, got {value:?}"
                )));
            };
            if !valid_date(d.year, d.month, d.day) {
                return Err(ValueError::Range(format!("invalid DATE {d:?}")));
            }
            let days = days_from_civil(d.year, d.month, d.day) - DAYS_1990;
            if !(0..=DATE_MAX_DAYS).contains(&days) {
                return Err(ValueError::Range(format!(
                    "DATE {d:?} outside 1990-01-01..2168-12-31"
                )));
            }
            Ok((days as u16).to_be_bytes().to_vec())
        }
        sdt::TIME => {
            let ms = match value {
                S7TagValue::DurationNs(ns) => ns / NS_PER_MS,
                S7TagValue::Int(ms) => *ms as i64,
                other => {
                    return Err(ValueError::Type(format!(
                        "TIME takes DurationNs or Int(ms), got {other:?}"
                    )))
                }
            };
            let ms32 = i32::try_from(ms)
                .map_err(|_| ValueError::Range(format!("TIME {ms}ms overflows i32")))?;
            Ok(ms32.to_be_bytes().to_vec())
        }
        sdt::LTIME => {
            let ns = match value {
                S7TagValue::DurationNs(ns) => *ns,
                S7TagValue::Int(ns) => i64::try_from(*ns)
                    .map_err(|_| ValueError::Range(format!("LTIME {ns} overflows i64")))?,
                other => {
                    return Err(ValueError::Type(format!(
                        "LTIME takes DurationNs or Int(ns), got {other:?}"
                    )))
                }
            };
            Ok(ns.to_be_bytes().to_vec())
        }
        sdt::TIMEOFDAY => {
            let ms = match value {
                S7TagValue::TimeOfDayNs(ns) => ns / 1_000_000,
                S7TagValue::Int(ms) if *ms >= 0 => *ms as u64,
                other => {
                    return Err(ValueError::Type(format!(
                        "TIMEOFDAY takes TimeOfDayNs or Int(ms), got {other:?}"
                    )))
                }
            };
            if ms >= MS_PER_DAY {
                return Err(ValueError::Range(format!("TIMEOFDAY {ms}ms >= 86400000")));
            }
            Ok((ms as u32).to_be_bytes().to_vec())
        }
        sdt::LTOD => {
            let ns = match value {
                S7TagValue::TimeOfDayNs(ns) => *ns,
                S7TagValue::Int(ns) if *ns >= 0 => *ns as u64,
                other => {
                    return Err(ValueError::Type(format!(
                        "LTOD takes TimeOfDayNs or Int(ns), got {other:?}"
                    )))
                }
            };
            if ns >= NS_PER_DAY {
                return Err(ValueError::Range(format!("LTOD {ns}ns >= 24h")));
            }
            Ok(ns.to_be_bytes().to_vec())
        }
        sdt::LDT => {
            let ns = match value {
                S7TagValue::DateTime(dt) => {
                    if !dt.is_valid() {
                        return Err(ValueError::Range(format!("invalid LDT {dt:?}")));
                    }
                    let ns = dt
                        .unix_nanos()
                        .ok_or_else(|| ValueError::Range(format!("LDT {dt:?} out of i64 range")))?;
                    if ns < 0 {
                        return Err(ValueError::Range(format!("LDT {dt:?} before 1970-01-01")));
                    }
                    ns as u64
                }
                S7TagValue::Int(ns) if *ns >= 0 => u64::try_from(*ns)
                    .map_err(|_| ValueError::Range(format!("LDT {ns} overflows u64")))?,
                other => {
                    return Err(ValueError::Type(format!(
                        "LDT takes DateTime or Int(ns), got {other:?}"
                    )))
                }
            };
            Ok(ns.to_be_bytes().to_vec())
        }
        sdt::DATEANDTIME => {
            let S7TagValue::DateTime(dt) = value else {
                return Err(ValueError::Type(format!(
                    "DATE_AND_TIME takes DateTime, got {value:?}"
                )));
            };
            if !dt.is_valid() || !(1990..=2089).contains(&dt.year) {
                return Err(ValueError::Range(format!(
                    "DATE_AND_TIME {dt:?} outside 1990..=2089"
                )));
            }
            let yy = (dt.year % 100) as u32;
            let ms = dt.nanosecond / 1_000_000;
            Ok(vec![
                to_bcd(yy),
                to_bcd(u32::from(dt.month)),
                to_bcd(u32::from(dt.day)),
                to_bcd(u32::from(dt.hour)),
                to_bcd(u32::from(dt.minute)),
                to_bcd(u32::from(dt.second)),
                to_bcd(ms / 10),
                (((ms % 10) as u8) << 4) | dt.weekday(),
            ])
        }
        sdt::S5TIME => {
            let ms = match value {
                S7TagValue::DurationNs(ns) => ns / NS_PER_MS,
                S7TagValue::Int(ms) => *ms as i64,
                other => {
                    return Err(ValueError::Type(format!(
                        "S5TIME takes DurationNs or Int(ms), got {other:?}"
                    )))
                }
            };
            if !(0..=9_990_000).contains(&ms) {
                return Err(ValueError::Range(format!(
                    "S5TIME {ms}ms outside 0..=9990000ms"
                )));
            }
            for (code, base) in S5_BASES_MS.iter().enumerate() {
                if ms <= 999 * base {
                    let count = (ms / base) as u32;
                    let word = ((code as u16) << 12)
                        | (((count / 100) as u16) << 8)
                        | u16::from(to_bcd(count % 100));
                    return Ok(word.to_be_bytes().to_vec());
                }
            }
            Err(ValueError::Range(format!("S5TIME {ms}ms out of range")))
        }
        _ => match value {
            S7TagValue::Raw(b) => Ok(b.clone()),
            other => Err(ValueError::Type(format!(
                "unsupported write datatype {name} ({softdatatype}) for {other:?}"
            ))),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_siemens_dates_times_and_strings() {
        // STRING
        let raw_s = encode_tag_value(sdt::STRING, &S7TagValue::String("HELLO".into()), 16).unwrap();
        assert_eq!(raw_s.len(), 18);
        assert_eq!(raw_s[0], 16);
        assert_eq!(raw_s[1], 5);
        assert_eq!(
            decode_tag_value(sdt::STRING, &raw_s),
            S7TagValue::String("HELLO".into())
        );

        // WSTRING with CJK characters
        let raw_ws =
            encode_tag_value(sdt::WSTRING, &S7TagValue::String("辉烁PLC".into()), 10).unwrap();
        assert_eq!(raw_ws.len(), 24);
        assert_eq!(
            decode_tag_value(sdt::WSTRING, &raw_ws),
            S7TagValue::String("辉烁PLC".into())
        );

        // DATE
        let d = S7Date {
            year: 2026,
            month: 12,
            day: 19,
        };
        let raw_d = encode_tag_value(sdt::DATE, &S7TagValue::Date(d), 0).unwrap();
        assert_eq!(decode_tag_value(sdt::DATE, &raw_d), S7TagValue::Date(d));

        // DATE_AND_TIME
        let dt = S7DateTime {
            year: 2026,
            month: 12,
            day: 19,
            hour: 15,
            minute: 30,
            second: 45,
            nanosecond: 123_000_000,
        };
        let raw_dt = encode_tag_value(sdt::DATEANDTIME, &S7TagValue::DateTime(dt), 0).unwrap();
        assert_eq!(raw_dt.len(), 8);
        assert_eq!(
            decode_tag_value(sdt::DATEANDTIME, &raw_dt),
            S7TagValue::DateTime(dt)
        );

        // S5TIME (12.5s = 125 * 100ms, timebase=1)
        let raw_s5 =
            encode_tag_value(sdt::S5TIME, &S7TagValue::DurationNs(12_500_000_000), 0).unwrap();
        assert_eq!(raw_s5, vec![0x11, 0x25]);
        assert_eq!(
            decode_tag_value(sdt::S5TIME, &raw_s5),
            S7TagValue::DurationNs(12_500_000_000)
        );

        // LDT nanosecond precision
        let dt_ns = S7DateTime {
            year: 2026,
            month: 6,
            day: 1,
            hour: 8,
            minute: 0,
            second: 1,
            nanosecond: 987_654_321,
        };
        let raw_ldt = encode_tag_value(sdt::LDT, &S7TagValue::DateTime(dt_ns), 0).unwrap();
        assert_eq!(
            decode_tag_value(sdt::LDT, &raw_ldt),
            S7TagValue::DateTime(dt_ns)
        );
    }
}
