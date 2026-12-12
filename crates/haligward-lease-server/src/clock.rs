//! OS clock sampling. Clock readings must never be leaked in public errors.
use std::time::{SystemTime, UNIX_EPOCH};

use haligward_lease_wire::{format_utc_nanos, valid_uuid};

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("clock unavailable")]
pub struct ClockError;

/// A sample used internally to compare deadlines within one boot session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClockSample {
    pub wall: SystemTime,
    pub monotonic_ns: i64,
    pub boot_session_id: String,
}

impl ClockSample {
    /// Formats `self.wall` as UTC RFC3339 with 9 fractional digits matching Go `dateLayout`.
    pub fn wall_timestamp(&self) -> Result<String, ClockError> {
        system_time_to_rfc3339(self.wall)
    }

    /// Formats `self.wall + delta_ns` as UTC RFC3339 with 9 fractional digits.
    pub fn wall_timestamp_plus_ns(&self, delta_ns: i64) -> Result<String, ClockError> {
        let base = self
            .wall
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ClockError)?;
        let base_secs = i64::try_from(base.as_secs()).map_err(|_| ClockError)?;
        let base_nanos = i64::from(base.subsec_nanos());
        let total = i128::from(base_secs)
            .checked_mul(1_000_000_000)
            .and_then(|v| v.checked_add(i128::from(base_nanos)))
            .and_then(|v| v.checked_add(i128::from(delta_ns)))
            .ok_or(ClockError)?;
        let secs = i64::try_from(total.div_euclid(1_000_000_000)).map_err(|_| ClockError)?;
        let nanos = u32::try_from(total.rem_euclid(1_000_000_000)).map_err(|_| ClockError)?;
        Ok(format_utc_nanos(secs, nanos))
    }
}

pub fn system_time_to_rfc3339(t: SystemTime) -> Result<String, ClockError> {
    let dur = t.duration_since(UNIX_EPOCH).map_err(|_| ClockError)?;
    let secs = i64::try_from(dur.as_secs()).map_err(|_| ClockError)?;
    Ok(format_utc_nanos(secs, dur.subsec_nanos()))
}

pub fn normalize_boot_session_id(raw: &str) -> Result<String, ClockError> {
    let canonical = raw.trim().to_ascii_lowercase();
    if !valid_uuid(&canonical) {
        return Err(ClockError);
    }
    Ok(canonical)
}

pub trait Clock: Send + Sync {
    fn sample(&self) -> Result<ClockSample, ClockError>;
}

pub fn read_clock_sample(clock: &dyn Clock) -> Result<ClockSample, ClockError> {
    let sample = clock.sample()?;
    if !valid_uuid(&sample.boot_session_id) || sample.monotonic_ns < 0 {
        return Err(ClockError);
    }
    let _ = sample
        .wall
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ClockError)?;
    Ok(sample)
}

#[derive(Debug, Default, Clone, Copy)]
pub struct OsClock;

impl Clock for OsClock {
    fn sample(&self) -> Result<ClockSample, ClockError> {
        #[cfg(target_os = "linux")]
        let id = nix::time::ClockId::CLOCK_BOOTTIME;
        #[cfg(target_os = "macos")]
        let id = nix::time::ClockId::from_raw(nix::libc::CLOCK_MONOTONIC_RAW);
        let t = nix::time::clock_gettime(id).map_err(|_| ClockError)?;
        let monotonic_ns = t
            .tv_sec()
            .checked_mul(1_000_000_000)
            .and_then(|v| v.checked_add(t.tv_nsec()))
            .filter(|v| *v >= 0)
            .ok_or(ClockError)?;
        let boot_session_id = normalize_boot_session_id(&boot_session_id_raw()?)?;
        Ok(ClockSample {
            wall: SystemTime::now(),
            monotonic_ns,
            boot_session_id,
        })
    }
}

#[cfg(target_os = "linux")]
fn boot_session_id_raw() -> Result<String, ClockError> {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(|_| ClockError)
}

#[cfg(target_os = "macos")]
fn boot_session_id_raw() -> Result<String, ClockError> {
    use sysctl::Sysctl;
    let ctl = sysctl::Ctl::new("kern.bootsessionuuid").map_err(|_| ClockError)?;
    ctl.value_string().map_err(|_| ClockError)
}
