//! Console ticket gate.
//!
//! When enabled, hbbs only brokers a connection if the requester carries a valid, unexpired
//! ticket from the self-hosted console (`POST /api/ticket`) for the target device. A stock
//! client sends no ticket and is refused. The ticket is a JWT (HS256) signed with the same
//! secret as the console's `JWT_SECRET`, so no call to the console is needed.
//!
//! The ticket rides in the existing `licence_key` field as `<key>|<ticket>`, which keeps the
//! protocol and the `hbb_common` submodule untouched. Stock servers see an unknown key and
//! refuse, so a client built for this gate only works against this server (or a stock server
//! started without `-k`, which ignores the field).
//!
//! Environment:
//! * `CONSOLE_JWT_SECRET` the console's `JWT_SECRET` (gate stays off when empty)
//! * `CONSOLE_GATE`       `Y` refuse requests without a valid ticket, `soft` only log them
//!
//! Not covered: direct IP connections never touch hbbs; the device's own console check
//! (client option `console-authorize`) covers those. Tickets are not single-use here (a
//! relay fallback sends the same ticket a second time); the device enforces single use.

use hbb_common::log;
use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use once_cell::sync::Lazy;
use serde::Deserialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Off,
    Soft,
    Enforce,
}

#[derive(Deserialize)]
struct Claims {
    typ: String,
    tid: String,
    #[allow(dead_code)]
    exp: u64,
}

static CONFIG: Lazy<(Mode, String)> = Lazy::new(|| {
    let secret = std::env::var("CONSOLE_JWT_SECRET").unwrap_or_default();
    let mode = match std::env::var("CONSOLE_GATE").unwrap_or_default().trim() {
        "Y" | "y" => Mode::Enforce,
        "soft" => Mode::Soft,
        _ => Mode::Off,
    };
    if mode != Mode::Off && secret.len() < 32 {
        log::error!("CONSOLE_GATE is set but CONSOLE_JWT_SECRET is missing or shorter than 32 characters: gate disabled");
        return (Mode::Off, String::new());
    }
    if mode != Mode::Off {
        log::info!("Console ticket gate: {:?}", mode);
    }
    (mode, secret)
});

/// Split `<key>|<ticket>` into the key and the ticket (empty when there is none).
pub fn split_licence(raw: &str) -> (&str, &str) {
    raw.split_once('|').unwrap_or((raw, ""))
}

fn bare(id: &str) -> &str {
    id.split('@').next().unwrap_or(id)
}

/// Is a connection to `target_id` allowed with this ticket, under the configured mode?
pub fn check(ticket: &str, target_id: &str) -> Result<(), &'static str> {
    check_with(CONFIG.0, &CONFIG.1, ticket, target_id)
}

pub fn check_with(
    mode: Mode,
    secret: &str,
    ticket: &str,
    target_id: &str,
) -> Result<(), &'static str> {
    if mode == Mode::Off {
        return Ok(());
    }
    let verdict = verify(secret, ticket, target_id);
    match (mode, verdict) {
        (_, Ok(())) => Ok(()),
        (Mode::Soft, Err(why)) => {
            log::warn!("Console gate (soft): would refuse {}: {}", target_id, why);
            Ok(())
        }
        (_, Err(why)) => Err(why),
    }
}

fn verify(secret: &str, ticket: &str, target_id: &str) -> Result<(), &'static str> {
    if ticket.is_empty() {
        return Err("no console ticket");
    }
    let mut v = Validation::new(Algorithm::HS256);
    v.validate_exp = true;
    let data = decode::<Claims>(ticket, &DecodingKey::from_secret(secret.as_bytes()), &v)
        .map_err(|_| "invalid or expired console ticket")?;
    if data.claims.typ != "rd-ticket" {
        return Err("not a connection ticket");
    }
    if data.claims.tid != bare(target_id) {
        return Err("ticket is for another device");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{encode, EncodingKey, Header};
    use serde_json::json;

    const SECRET: &str = "0123456789abcdef0123456789abcdef";

    fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn ticket(secret: &str, typ: &str, tid: &str, exp: u64) -> String {
        encode(
            &Header::default(),
            &json!({"sub":"shel","cid":"111111","tid":tid,"jti":"x","typ":typ,"exp":exp}),
            &EncodingKey::from_secret(secret.as_bytes()),
        )
        .unwrap()
    }

    #[test]
    fn splits_licence() {
        assert_eq!(split_licence("KEY|a.b.c"), ("KEY", "a.b.c"));
        assert_eq!(split_licence("KEY"), ("KEY", ""));
        assert_eq!(split_licence(""), ("", ""));
        assert_eq!(split_licence("KEY|"), ("KEY", ""));
    }

    #[test]
    fn off_allows_everything() {
        assert!(check_with(Mode::Off, SECRET, "", "123456").is_ok());
    }

    #[test]
    fn valid_ticket_passes() {
        let t = ticket(SECRET, "rd-ticket", "123456", now() + 60);
        assert!(check_with(Mode::Enforce, SECRET, &t, "123456").is_ok());
        // ids can carry a server suffix
        assert!(check_with(Mode::Enforce, SECRET, &t, "123456@rd.example").is_ok());
    }

    #[test]
    fn refuses_missing_wrong_or_expired() {
        let good = ticket(SECRET, "rd-ticket", "123456", now() + 60);
        assert_eq!(
            check_with(Mode::Enforce, SECRET, "", "123456"),
            Err("no console ticket")
        );
        assert!(check_with(Mode::Enforce, SECRET, &good, "654321").is_err());
        let other = ticket("another-secret-another-secret-aaaa", "rd-ticket", "123456", now() + 60);
        assert!(check_with(Mode::Enforce, SECRET, &other, "123456").is_err());
        let user_token = ticket(SECRET, "", "123456", now() + 60);
        assert!(check_with(Mode::Enforce, SECRET, &user_token, "123456").is_err());
        let old = ticket(SECRET, "rd-ticket", "123456", now().saturating_sub(600));
        assert!(check_with(Mode::Enforce, SECRET, &old, "123456").is_err());
        assert!(check_with(Mode::Enforce, SECRET, "garbage", "123456").is_err());
    }

    #[test]
    fn soft_mode_logs_but_allows() {
        assert!(check_with(Mode::Soft, SECRET, "", "123456").is_ok());
        assert!(check_with(Mode::Soft, SECRET, "garbage", "123456").is_ok());
    }
}
