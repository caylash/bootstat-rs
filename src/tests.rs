use crate::{BootHistory, Error, open, parse};

const LOG: usize = 0x800;
const SIZE: usize = 0x10000;
const START: usize = 0x20;

fn put(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn fixture(first: usize, next: usize) -> Vec<u8> {
    let mut bytes = vec![0; LOG + SIZE];
    put(&mut bytes, 0, 0xc8);
    bytes[10] = 1;
    bytes[0x30] = 2;
    put(&mut bytes, 0x34, 42);
    put(&mut bytes, 0x38, 41);
    put(&mut bytes, 0x3c, 39);
    put(&mut bytes, LOG, 4);
    put(&mut bytes, LOG + 4, START as u32);
    put(&mut bytes, LOG + 8, SIZE as u32);
    put(&mut bytes, LOG + 12, next as u32);
    put(&mut bytes, LOG + 16, first as u32);
    bytes
}

fn record(application: u32, code: u32, payload: &[u8]) -> Vec<u8> {
    let mut bytes = 0x1234_5678_90ab_cdefu64.to_le_bytes().to_vec();
    bytes.extend(0..16);
    bytes.extend_from_slice(&(40 + payload.len() as u32).to_le_bytes());
    bytes.extend_from_slice(&2u32.to_le_bytes());
    bytes.extend_from_slice(&application.to_le_bytes());
    bytes.extend_from_slice(&code.to_le_bytes());
    bytes.extend_from_slice(payload);
    bytes
}

fn boot(previous_boot_id: u32) -> Vec<u8> {
    boot_at(previous_boot_id, [2024, 2, 29, 13, 14, 15, 678, 4])
}

fn boot_at(previous_boot_id: u32, fields: [u16; 8]) -> Vec<u8> {
    let mut data = Vec::new();
    for field in fields {
        data.extend_from_slice(&field.to_le_bytes());
    }
    data.extend_from_slice(&[0; 8]);
    data.extend_from_slice(&previous_boot_id.to_le_bytes());
    record(3, 1, &data)
}

fn linear(records: &[u8]) -> Vec<u8> {
    let mut bytes = fixture(START, START + records.len());
    bytes[LOG + START..LOG + START + records.len()].copy_from_slice(records);
    bytes
}

#[test]
fn reads_status_and_retained_events() {
    let mut bytes = linear(&[boot(41), record(7, 1, &[4, 5]), record(3, 99, &[])].concat());
    let history = parse(&bytes).unwrap();
    let status = history.status.unwrap();
    assert_eq!(status.last_boot_id, 42);
    assert!(status.last_boot_succeeded);
    assert!(!status.last_boot_shutdown);
    assert_eq!(status.boot_attempt_count, 2);
    assert_eq!(status.last_successful_shutdown_boot_id, 41);
    assert_eq!(status.last_reported_abnormal_shutdown_boot_id, 39);

    assert_eq!(history.boots.len(), 1);
    let boot = history.boots[0];
    assert_eq!(boot.previous_boot_id, 41);
    assert_eq!(boot.timestamp.to_string(), "2024-02-29 13:14:15.678");
    assert_eq!(boot.offset, LOG + START);
    assert_eq!(history.events.len(), 3);
    let event = &history.events[1];
    assert_eq!(event.offset, boot.offset + 68);
    assert_eq!(event.timestamp, 0x1234_5678_90ab_cdef);
    assert_eq!(event.application_id, "03020100-0504-0706-0809-0a0b0c0d0e0f");
    assert_eq!((event.level, event.application_type, event.code), (2, 7, 1));
    assert_eq!(event.data, [4, 5]);
    assert!(history.events[2].data.is_empty());

    put(&mut bytes, 0, 0);
    assert_eq!(parse(&bytes).unwrap().status, None);
}

#[test]
fn names_known_events_and_keeps_unknown_codes() {
    let records = [
        record(3, 0, &[]),
        boot(0),
        record(3, 49, &[]),
        record(3, 80, &[]),
        record(3, 89, &[1, 2]),
        record(7, 49, &[]),
    ];
    let history = parse(&linear(&records.concat())).unwrap();
    let events = &history.events;
    assert_eq!(events[0].name(), Some("End of log"));
    assert_eq!(events[1].name(), Some("Initialized"));
    assert_eq!(events[2].name(), Some("Launch OS"));
    assert_eq!(events[3].name(), Some("Boot loader log entry"));
    assert_eq!(events[4].name(), None);
    assert_eq!(events[4].code, 89);
    assert_eq!(events[4].data, [1, 2]);
    assert_eq!(events[5].name(), None);
}

#[test]
fn wrapped_log_preserves_order_and_skips_unused_tail() {
    let older = boot(40);
    let newer = boot(41);
    for padding in [0, 12, 28, 128] {
        let first = SIZE - padding - older.len();
        let next = START + newer.len();
        let mut bytes = fixture(first, next);
        let log = &mut bytes[LOG..];
        log[first..first + older.len()].copy_from_slice(&older);
        log[START..next].copy_from_slice(&newer);
        log[next..first].fill(0xff);
        let history = parse(&bytes).unwrap();
        assert_eq!(history.events.len(), 2);
        assert_eq!(history.boots[0].previous_boot_id, 40);
        assert_eq!(history.boots[1].previous_boot_id, 41);
        assert_eq!(history.boots[1].offset, LOG + START);
    }
}

#[test]
fn record_at_end_of_log_is_read_once() {
    let event = boot(42);
    let first = SIZE - event.len();
    for next in [START, SIZE] {
        let mut bytes = fixture(first, next);
        bytes[LOG + first..].copy_from_slice(&event);
        let history = parse(&bytes).unwrap();
        assert_eq!(history.events.len(), 1);
        assert_eq!(history.boots.len(), 1);
        assert_eq!(history.boots[0].offset, LOG + first);
    }
}

#[test]
fn empty_log_ignores_stale_records() {
    let mut bytes = linear(&boot(1));
    put(&mut bytes, LOG + 12, START as u32);
    let history = parse(&bytes).unwrap();
    assert!(history.boots.is_empty() && history.events.is_empty());
}

fn check_error(result: Result<BootHistory, Error>, at: usize) {
    assert!(matches!(result, Err(Error::Malformed { offset, .. }) if offset == at));
}

#[test]
fn validates_header_and_log_bounds() {
    let mut bytes = linear(&boot(42));
    for end in [0, LOG - 1, LOG, LOG + 19, bytes.len() - 1] {
        assert!(matches!(parse(&bytes[..end]), Err(Error::Malformed { .. })));
    }
    for (at, value) in [
        (0, 63),
        (0, 2049),
        (LOG + 4, 19),
        (LOG + 8, 0),
        (LOG + 8, u32::MAX),
        (LOG + 12, 1),
        (LOG + 12, u32::MAX),
        (LOG + 16, 0),
        (LOG + 16, SIZE as u32),
    ] {
        let mut bad = bytes.clone();
        put(&mut bad, at, value);
        check_error(parse(&bad), at);
    }
    put(&mut bytes, LOG, 5);
    assert_eq!(parse(&bytes), Err(Error::UnsupportedVersion(5)));
}

#[test]
fn rejects_invalid_sizes_and_dates() {
    let at = LOG + START;
    for size in [0, 39, 69, u32::MAX] {
        let mut bytes = linear(&boot(1));
        put(&mut bytes, at + 24, size);
        check_error(parse(&bytes), at + 24);
    }
    check_error(parse(&linear(&[0; 39])), at);
    check_error(parse(&linear(&record(3, 1, &[0; 27]))), at + 40);
    let mut event = boot(1);
    event[46] = 25;
    check_error(parse(&linear(&event)), at + 46);
    event[42] = 13;
    check_error(parse(&linear(&event)), at + 40);
}

#[test]
fn validates_boot_year_and_millisecond_limits() {
    let payload = LOG + START + 40;
    let parse_time = |year, millis| {
        let event = boot_at(1, [year, 1, 1, 0, 0, 59, millis, 1]);
        parse(&linear(&event))
    };
    let history = parse_time(1601, 999).unwrap();
    assert_eq!(
        history.boots[0].timestamp.to_string(),
        "1601-01-01 00:00:59.999"
    );
    for year in [0, 1600, 0x8000, u16::MAX] {
        check_error(parse_time(year, 0), payload);
    }
    for millis in [1000, 1999, u16::MAX] {
        check_error(parse_time(2024, millis), payload + 12);
    }
}

#[test]
fn reads_a_file_from_disk() {
    let path = std::env::temp_dir().join(format!("bootstat-{}.dat", std::process::id()));
    let bytes = linear(&boot(42));
    let mut file = std::fs::File::create_new(&path).unwrap();
    std::io::Write::write_all(&mut file, &bytes).unwrap();
    drop(file);
    let result = open(&path);
    std::fs::remove_file(&path).unwrap();
    assert_eq!(result, parse(&bytes));
    assert_eq!(open(&path), Err(Error::Io(std::io::ErrorKind::NotFound)));
}

#[cfg(feature = "serde")]
#[test]
fn serializes_boot_history() {
    let history = parse(&linear(&boot(41))).unwrap();
    let json = serde_json::to_value(&history).unwrap();
    assert_eq!(json["status"]["last_boot_id"], 42);
    assert_eq!(json["boots"][0]["previous_boot_id"], 41);
    assert_eq!(json["boots"][0]["timestamp"], "2024-02-29T13:14:15.678");
    assert_eq!(json["events"][0]["application_type"], 3);
}
