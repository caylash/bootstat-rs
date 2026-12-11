use crate::{Boot, BootHistory, BootStatus, Error, Event, INITIALIZED, WINDOWS_LOADER};
use chrono::NaiveDate;

const STATUS_LEN: usize = 0x800;
const LOG_VERSION: u32 = 4;
const LOG_HEADER_LEN: usize = 20;
const EVENT_SIZE_AT: usize = 24;
const EVENT_HEADER_LEN: usize = 40;
const WINDOWS_EPOCH_YEAR: i16 = 1601;

fn malformed(offset: usize, reason: &'static str) -> Error {
    Error::Malformed { offset, reason }
}

fn word(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn dword(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

fn status(header: &[u8]) -> Result<Option<BootStatus>, Error> {
    match dword(header, 0) as usize {
        0 => Ok(None),
        0x40..=STATUS_LEN => Ok(Some(BootStatus {
            last_boot_id: dword(header, 0x34),
            last_boot_succeeded: header[0x0a] != 0,
            last_boot_shutdown: header[0x0b] != 0,
            boot_attempt_count: header[0x30],
            last_successful_shutdown_boot_id: dword(header, 0x38),
            last_reported_abnormal_shutdown_boot_id: dword(header, 0x3c),
        })),
        _ => Err(malformed(0, "invalid status size")),
    }
}

pub(super) fn decode(bytes: &[u8]) -> Result<BootHistory, Error> {
    let (header, log) = bytes
        .split_at_checked(STATUS_LEN)
        .ok_or_else(|| malformed(0, "truncated status block"))?;
    if log.len() < LOG_HEADER_LEN {
        return Err(malformed(STATUS_LEN, "truncated log header"));
    }
    let version = dword(log, 0);
    if version != LOG_VERSION {
        return Err(Error::UnsupportedVersion(version));
    }

    let start = dword(log, 4) as usize;
    let end = dword(log, 8) as usize;
    let next = dword(log, 12) as usize;
    let first = dword(log, 16) as usize;
    if end > log.len() || end < LOG_HEADER_LEN + EVENT_HEADER_LEN {
        return Err(malformed(STATUS_LEN + 8, "invalid log size"));
    }
    if !(LOG_HEADER_LEN..=end - EVENT_HEADER_LEN).contains(&start) {
        return Err(malformed(STATUS_LEN + 4, "invalid log start"));
    }
    if !(start..=end).contains(&next) {
        return Err(malformed(STATUS_LEN + 12, "invalid write offset"));
    }
    if !(start..end).contains(&first) {
        return Err(malformed(STATUS_LEN + 16, "invalid first offset"));
    }

    let mut history = BootHistory {
        status: status(header)?,
        boots: Vec::new(),
        events: Vec::new(),
    };
    if first > next {
        read_segment(&log[first..end], STATUS_LEN + first, true, &mut history)?;
        read_segment(&log[start..next], STATUS_LEN + start, false, &mut history)?;
    } else {
        read_segment(&log[first..next], STATUS_LEN + first, false, &mut history)?;
    }
    Ok(history)
}

fn read_segment(
    mut bytes: &[u8],
    mut offset: usize,
    wrapped_tail: bool,
    history: &mut BootHistory,
) -> Result<(), Error> {
    while !bytes.is_empty() {
        if wrapped_tail && (bytes.len() < EVENT_SIZE_AT + 4 || dword(bytes, EVENT_SIZE_AT) == 0) {
            // a wrapped log can leave a short tail
            break;
        }
        if bytes.len() < EVENT_HEADER_LEN {
            return Err(malformed(offset, "truncated event header"));
        }
        let size = dword(bytes, EVENT_SIZE_AT) as usize;
        if !(EVENT_HEADER_LEN..=bytes.len()).contains(&size) {
            return Err(malformed(offset + EVENT_SIZE_AT, "invalid event size"));
        }
        let (record, rest) = bytes.split_at(size);
        let application_type = dword(record, 32);
        let code = dword(record, 36);
        let data = &record[EVENT_HEADER_LEN..];
        if application_type == WINDOWS_LOADER && code == INITIALIZED {
            history.boots.push(boot(data, offset)?);
        }
        history.events.push(Event {
            offset,
            timestamp: u64::from(dword(record, 0)) | (u64::from(dword(record, 4)) << 32),
            application_id: guid(&record[8..24]),
            level: dword(record, 28),
            application_type,
            code,
            data: data.to_vec(),
        });
        bytes = rest;
        offset += size;
    }
    Ok(())
}

fn guid(bytes: &[u8]) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}", // first three little-endian
        dword(bytes, 0),
        word(bytes, 4),
        word(bytes, 6),
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

fn boot(data: &[u8], offset: usize) -> Result<Boot, Error> {
    let payload = offset + EVENT_HEADER_LEN;
    if data.len() < 28 {
        return Err(malformed(payload, "truncated boot record"));
    }
    let field = |at| u32::from(word(data, at));
    let year = word(data, 0) as i16;
    if year < WINDOWS_EPOCH_YEAR {
        return Err(malformed(payload, "invalid boot year"));
    }
    let date = NaiveDate::from_ymd_opt(i32::from(year), field(2), field(4))
        .ok_or_else(|| malformed(payload, "invalid boot date"))?;
    let millis = field(12);
    if millis > 999 {
        return Err(malformed(payload + 12, "invalid boot milliseconds"));
    }
    let timestamp = date
        .and_hms_milli_opt(field(6), field(8), field(10), millis)
        .ok_or_else(|| malformed(payload + 6, "invalid boot time"))?;
    Ok(Boot {
        previous_boot_id: dword(data, 24),
        timestamp,
        offset,
    })
}
