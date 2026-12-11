# bootstat

[![crates.io](https://img.shields.io/crates/v/bootstat.svg)](https://crates.io/crates/bootstat)
[![docs.rs](https://docs.rs/bootstat/badge.svg)](https://docs.rs/bootstat)
[![license](https://img.shields.io/crates/l/bootstat.svg)](#license)

## Features

- Windows `bootstat.dat` · version 4 log · 2 KiB status block
- Boot IDs, calendar times, shutdown status
- Circular event log · application GUIDs, event names, raw codes and payloads
- Optional `serde` · JSON, flat boot rows

## Installation

| Features | Command |
| --- | --- |
| Default | `cargo add bootstat` |
| `serde` | `cargo add bootstat --features serde` |

## Usage

```rust,no_run
fn main() -> Result<(), bootstat::Error> {
    let history = bootstat::open("bootstat.dat")?;
    for boot in history.boots {
        println!("{}  previous_boot_id={}", boot.timestamp, boot.previous_boot_id);
    }
    Ok(())
}
```

## API

| Call | Result |
| --- | --- |
| `bootstat::open(path)` | `BootHistory` from disk |
| `bootstat::parse(&bytes)` | `BootHistory` from memory |
| `history.status` | Optional status snapshot |
| `status.last_boot_id` | Latest boot ID in the header |
| `history.boots` | Loader initialization records · time zone unspecified |
| `boot.previous_boot_id` | Previous boot ID at loader initialization |
| `history.events` | Retained events in log order |
| `event.timestamp` | Raw value · unspecified units |
| `event.name()` | Known name or `None` |
| `event.code` | Raw numeric code |

## Format references

- [Boot log layout](https://clarkiv.dev/posts/Windows-bootstat-parser/)
- [Circular log traversal and event codes](https://github.com/gtworek/PSBits/blob/master/DFIR/Extract-BootTimes.ps1)
- [Boot status fields](https://github.com/dmaivel/ntoseye/blob/master/src/analysis/blackbox.rs)

## License

- [MIT](https://opensource.org/licenses/MIT) OR [Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0)
