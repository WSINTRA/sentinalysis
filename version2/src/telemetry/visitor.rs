//! The same-day visitor hash.
//!
//! `visitor = HMAC-SHA256(day_salt, ip ‖ browser ‖ os ‖ app)`, cut to 16 hex
//! digits. `day_salt` is 32 random bytes held only in the daemon's memory,
//! replaced at UTC midnight, never written down or sent anywhere. So:
//!
//! - the same person on the same day, browser and app gets the same hash,
//!   which is all "unique visitors per day" needs;
//! - hashes of different days cannot be linked, by anyone (the author
//!   included), because yesterday's salt no longer exists;
//! - a daemon restart makes a new salt mid-day, so a returning visitor can
//!   be counted twice that day. That overcount is accepted.
//!
//! The IP goes into the HMAC and nowhere else. It is only ever the address
//! of a beacon request to the app's own page: this has nothing to do with
//! the addresses in tailed nginx logs, which never reach this code.

use chrono::{DateTime, NaiveDate, Utc};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use std::net::IpAddr;

/// Hex digits kept of the HMAC.
pub const VISITOR_HEX_LEN: usize = 16;

/// The day's salt, replaced when the UTC day changes.
pub struct DaySalt {
    day: NaiveDate,
    key: hmac::Key,
    rng: SystemRandom,
}

impl DaySalt {
    /// A fresh random salt for the day of `now`.
    ///
    /// # Panics
    /// When the OS random source fails (it does not, in practice).
    #[must_use]
    pub fn new(now: DateTime<Utc>) -> Self {
        let rng = SystemRandom::new();
        let key = random_key(&rng);
        Self {
            day: now.date_naive(),
            key,
            rng,
        }
    }

    /// The visitor hash for a request at `now`. Rotates the salt first when
    /// `now` is on a later UTC day than the current salt.
    pub fn visitor(
        &mut self,
        now: DateTime<Utc>,
        ip: IpAddr,
        browser: &str,
        os: &str,
        app: &str,
    ) -> String {
        if now.date_naive() != self.day {
            self.day = now.date_naive();
            self.key = random_key(&self.rng);
        }
        let mut ctx = hmac::Context::with_key(&self.key);
        ctx.update(ip.to_string().as_bytes());
        for part in [browser, os, app] {
            // A separator that cannot occur in the parts keeps the
            // concatenation unambiguous.
            ctx.update(&[0x1f]);
            ctx.update(part.as_bytes());
        }
        let tag = ctx.sign();
        hex(&tag.as_ref()[..VISITOR_HEX_LEN / 2])
    }

    /// The UTC day the current salt belongs to.
    #[must_use]
    pub fn day(&self) -> NaiveDate {
        self.day
    }
}

fn random_key(rng: &SystemRandom) -> hmac::Key {
    let mut bytes = [0u8; 32];
    rng.fill(&mut bytes).expect("OS random source");
    hmac::Key::new(hmac::HMAC_SHA256, &bytes)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, b| {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// A visitor hash is exactly [`VISITOR_HEX_LEN`] lowercase hex digits.
#[must_use]
pub fn is_valid_visitor(v: &str) -> bool {
    v.len() == VISITOR_HEX_LEN && v.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn at(day: u32, hour: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, day, hour, 0, 0).unwrap()
    }

    const IP: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 7));

    #[test]
    fn test_visitor_stable_within_a_day() {
        let mut salt = DaySalt::new(at(9, 1));
        let a = salt.visitor(at(9, 1), IP, "chrome", "ios", "choreagry");
        let b = salt.visitor(at(9, 23), IP, "chrome", "ios", "choreagry");
        assert_eq!(a, b);
        assert!(is_valid_visitor(&a), "{a}");
    }

    #[test]
    fn test_visitor_changes_at_utc_midnight() {
        let mut salt = DaySalt::new(at(9, 23));
        let today = salt.visitor(at(9, 23), IP, "chrome", "ios", "choreagry");
        let tomorrow = salt.visitor(at(10, 0), IP, "chrome", "ios", "choreagry");
        assert_ne!(today, tomorrow);
        assert_eq!(salt.day(), at(10, 0).date_naive());
    }

    #[test]
    fn test_visitor_differs_by_ip_family_and_app() {
        let mut salt = DaySalt::new(at(9, 1));
        let base = salt.visitor(at(9, 1), IP, "chrome", "ios", "choreagry");
        let other_ip = IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 8));
        assert_ne!(
            base,
            salt.visitor(at(9, 1), other_ip, "chrome", "ios", "choreagry")
        );
        assert_ne!(
            base,
            salt.visitor(at(9, 1), IP, "safari", "ios", "choreagry")
        );
        assert_ne!(
            base,
            salt.visitor(at(9, 1), IP, "chrome", "ios", "newglobalware")
        );
    }

    #[test]
    fn test_new_salt_after_restart_gives_new_hash_same_day() {
        let a = DaySalt::new(at(9, 1)).visitor(at(9, 1), IP, "chrome", "ios", "choreagry");
        let b = DaySalt::new(at(9, 1)).visitor(at(9, 1), IP, "chrome", "ios", "choreagry");
        assert_ne!(a, b);
    }

    #[test]
    fn test_visitor_never_contains_the_address() {
        let v = DaySalt::new(at(9, 1)).visitor(at(9, 1), IP, "chrome", "ios", "choreagry");
        assert!(is_valid_visitor(&v) && !v.contains('.'));
        assert!(!is_valid_visitor("203.0.113.7"));
        assert!(!is_valid_visitor("0123456789ABCDEF"));
    }
}
