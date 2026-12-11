#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod log;
#[cfg(test)]
mod tests;

use chrono::NaiveDateTime;
use std::{fmt, fs, io, path::Path};

const WINDOWS_LOADER: u32 = 3;
const INITIALIZED: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[expect(missing_docs)]
pub enum Error {
    UnsupportedVersion(u32),
    Malformed { offset: usize, reason: &'static str },
    Io(io::ErrorKind),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion(version) => write!(f, "unsupported log version {version}"),
            Self::Malformed { offset, reason } => write!(f, "{reason} at byte {offset}"),
            Self::Io(kind) => write!(f, "cannot read boot log: {kind}"),
        }
    }
}

impl std::error::Error for Error {}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[expect(missing_docs)]
pub struct BootHistory {
    pub status: Option<BootStatus>,
    pub boots: Vec<Boot>,
    pub events: Vec<Event>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[expect(missing_docs)]
pub struct BootStatus {
    pub last_boot_id: u32,
    pub last_boot_succeeded: bool,
    pub last_boot_shutdown: bool,
    pub boot_attempt_count: u8,
    pub last_successful_shutdown_boot_id: u32,
    pub last_reported_abnormal_shutdown_boot_id: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[expect(missing_docs)]
pub struct Boot {
    pub previous_boot_id: u32,
    pub timestamp: NaiveDateTime,
    pub offset: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[expect(missing_docs)]
pub struct Event {
    pub offset: usize,
    pub timestamp: u64,
    pub application_id: String,
    pub level: u32,
    pub application_type: u32,
    pub code: u32,
    pub data: Vec<u8>,
}

impl Event {
    // `None` for unknown application and code pairs.
    #[expect(missing_docs)]
    pub fn name(&self) -> Option<&'static str> {
        match (self.application_type, self.code) {
            (_, 0) => Some("End of log"),
            (_, INITIALIZED) => Some("Initialized"),
            (WINDOWS_LOADER, 49) => Some("Launch OS"),
            (WINDOWS_LOADER, 80) => Some("Boot loader log entry"),
            _ => None,
        }
    }
}

#[expect(missing_docs)]
pub fn open(path: impl AsRef<Path>) -> Result<BootHistory, Error> {
    let bytes = fs::read(path).map_err(|error| Error::Io(error.kind()))?;
    parse(&bytes)
}

#[expect(missing_docs)]
pub fn parse(bytes: &[u8]) -> Result<BootHistory, Error> {
    log::decode(bytes)
}
