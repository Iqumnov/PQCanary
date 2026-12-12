//! PQCanary Core Engine
//! Memory-safe, high-performance cryptographic AST scanner.
//! This core is designed to be compiled to both native binaries and WebAssembly.

// Enforce strict memory safety paradigms
#![forbid(unsafe_code)]
#![allow(clippy::needless_bool, clippy::needless_range_loop)]

pub mod scanner;
pub mod refactor;
pub mod omega;
#[cfg(feature = "experimental-models")]
pub mod horizon;
#[cfg(feature = "experimental-models")]
pub mod bio;
pub mod wasm_bridge;
#[cfg(not(target_arch = "wasm32"))]
pub mod api;

#[cfg(all(test, feature = "experimental-models"))]
pub mod tests;

use zeroize::{Zeroize, ZeroizeOnDrop};
use serde::{Serialize, Deserialize};

/// Returns the current Unix epoch timestamp in seconds across both native and `wasm32` targets
/// (using `std::time::SystemTime` natively and `js_sys::Date::now()` in browsers/Node WASM).
pub fn current_unix_secs() -> u64 {
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
    #[cfg(target_arch = "wasm32")]
    {
        let ms = js_sys::Date::now();
        if ms.is_finite() && ms > 0.0 {
            (ms / 1000.0) as u64
        } else {
            0
        }
    }
}

/// Returns the current Unix epoch timestamp in milliseconds across native and `wasm32` targets.
pub fn current_unix_millis() -> u64 {
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }
    #[cfg(target_arch = "wasm32")]
    {
        let ms = js_sys::Date::now();
        if ms.is_finite() && ms > 0.0 {
            ms as u64
        } else {
            0
        }
    }
}

/// Returns the current Unix epoch timestamp in nanoseconds across native and `wasm32` targets.
pub fn current_unix_nanos() -> u64 {
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0)
    }
    #[cfg(target_arch = "wasm32")]
    {
        current_unix_millis().saturating_mul(1_000_000)
    }
}

/// Converts Unix epoch seconds to `(year, month, day, hour, minute, second)` in UTC
/// using Howard Hinnant's exact civil-from-days algorithm.
pub fn unix_secs_to_utc_ymdhms(secs: u64) -> (u32, u32, u32, u32, u32, u32) {
    let z = (secs / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = (y + if month <= 2 { 1 } else { 0 }) as u32;
    let sod = (secs % 86_400) as u32;
    let hour = sod / 3600;
    let min = (sod % 3600) / 60;
    let sec = sod % 60;
    (year, month, day, hour, min, sec)
}

/// Formats the current UTC timestamp in ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`) safely on native and `wasm32`.
pub fn current_iso8601_utc() -> String {
    let (y, m, d, hh, mm, ss) = unix_secs_to_utc_ymdhms(current_unix_secs());
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, m, d, hh, mm, ss)
}

/// Represents an extracted cryptographic key or sensitive string.
/// Implements ZeroizeOnDrop to ensure memory is securely overwritten
/// when this struct goes out of scope, preventing memory-dump attacks.
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SecureMaterial {
    pub raw_bytes: Vec<u8>,
    pub file_path: String,
    pub line_number: u32,
}

impl SecureMaterial {
    pub fn new(bytes: Vec<u8>, path: &str, line: u32) -> Self {
        Self {
            raw_bytes: bytes,
            file_path: path.to_string(),
            line_number: line,
        }
    }
}
