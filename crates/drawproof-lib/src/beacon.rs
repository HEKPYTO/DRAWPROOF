use std::net::IpAddr;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use drand::{Beacon, ChainInfo, UnixTime, VerifiedBeacon, Verifier, chains};
use serde::Deserialize;

use crate::error::{Error, Result, field};

pub const DEFAULT_URL: &str = "https://api.drand.sh";
const MAX_LATEST_ROUND_LAG: u64 = 4;

#[derive(Deserialize)]
struct RelayBeacon {
    round: u64,
    signature: String,
}

pub fn chain() -> ChainInfo {
    chains::quicknet()
}

pub fn parse(bytes: &[u8]) -> Result<Beacon> {
    let relay: RelayBeacon = serde_json::from_slice(bytes)
        .map_err(|error| field("beacon", format!("invalid JSON: {error}")))?;
    Beacon::from_hex(relay.round, &relay.signature, None)
        .map_err(|error| field("beacon.signature", error.to_string()))
}

static VERIFIER: OnceLock<Result<Verifier, String>> = OnceLock::new();

pub fn verify(beacon: &Beacon) -> Result<VerifiedBeacon> {
    let verifier =
        VERIFIER.get_or_init(|| Verifier::new(&chain()).map_err(|error| error.to_string()));
    let verifier = verifier
        .as_ref()
        .map_err(|error| field("beacon", error.clone()))?;
    verifier
        .verify(beacon)
        .map_err(|error| field("beacon.signature", error.to_string()))
}

pub fn verify_json(bytes: &[u8], expected_round: u64) -> Result<VerifiedBeacon> {
    let beacon = parse(bytes)?;
    if beacon.round != expected_round {
        return Err(field(
            "beacon.round",
            format!("expected {expected_round}, got {}", beacon.round),
        ));
    }
    verify(&beacon)
}

pub fn fetch_round(
    base_url: &str,
    round: u64,
    timeout: Duration,
) -> Result<Option<VerifiedBeacon>> {
    if round == 0 {
        return Err(field("beacon.round", "must be positive"));
    }
    let allow_http = validate_beacon_url(base_url)?;
    let url = format!(
        "{}/{}/public/{round}",
        base_url.trim_end_matches('/'),
        chain().hash()
    );
    match get(&url, timeout, allow_http) {
        Ok(bytes) => Ok(Some(verify_json(&bytes, round)?)),
        Err(FetchError::NotFound) => Ok(None),
        Err(FetchError::Other(error)) => Err(field("beacon.fetch", error)),
    }
}

pub fn fetch_latest(base_url: &str, timeout: Duration) -> Result<VerifiedBeacon> {
    let allow_http = validate_beacon_url(base_url)?;
    let url = format!(
        "{}/{}/public/latest",
        base_url.trim_end_matches('/'),
        chain().hash()
    );
    let bytes = get(&url, timeout, allow_http).map_err(|error| match error {
        FetchError::NotFound => field("beacon.fetch", "latest beacon not found"),
        FetchError::Other(error) => field("beacon.fetch", error),
    })?;
    let verified = verify(&parse(&bytes)?)?;
    if base_url.trim_end_matches('/') == DEFAULT_URL {
        ensure_fresh(&verified)?;
    }
    Ok(verified)
}

fn ensure_fresh(beacon: &VerifiedBeacon) -> Result<()> {
    let now = UnixTime::from(std::time::SystemTime::now());
    check_freshness(beacon.round(), chain().schedule().round_at(now))
}

fn check_freshness(round: u64, expected: Option<u64>) -> Result<()> {
    let Some(expected) = expected else {
        return Err(field(
            "beacon.freshness",
            "expected round is unknown for the local clock",
        ));
    };
    if round.saturating_add(MAX_LATEST_ROUND_LAG) < expected {
        return Err(field(
            "beacon.freshness",
            format!(
                "round {} is more than {MAX_LATEST_ROUND_LAG} rounds behind the local clock ({expected})",
                round
            ),
        ));
    }
    Ok(())
}

pub fn wait_for_round(base_url: &str, round: u64, timeout: Duration) -> Result<VerifiedBeacon> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| field("beacon.timeout", "is too large"))?;
    let mut last_error = None;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(last_error.take().unwrap_or_else(|| {
                field(
                    "beacon.round",
                    format!("round {round} was not available before the timeout"),
                )
            }));
        }
        let attempt = remaining.min(Duration::from_secs(10));
        match fetch_round(base_url, round, attempt) {
            Ok(Some(beacon)) => return Ok(beacon),
            Ok(None) => {}
            Err(Error::Field(message)) if message.starts_with("beacon.fetch") => {
                last_error = Some(Error::Field(message));
            }
            Err(error) => return Err(error),
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(last_error.take().unwrap_or_else(|| {
                field(
                    "beacon.round",
                    format!("round {round} was not available before the timeout"),
                )
            }));
        }
        std::thread::sleep(remaining.min(Duration::from_millis(500)));
    }
}

enum FetchError {
    NotFound,
    Other(String),
}

const MAX_BEACON_BYTES: u64 = 64 * 1024;

fn validate_beacon_url(base_url: &str) -> Result<bool> {
    let Some((scheme, rest)) = base_url.trim_end_matches('/').split_once("://") else {
        return Err(field("beacon.url", "must use https"));
    };
    let authority = rest.split('/').next().unwrap_or_default();
    if authority.is_empty() {
        return Err(field("beacon.url", "must use https"));
    }
    if authority.contains('@') {
        return Err(field("beacon.url", "must not contain credentials"));
    }
    if scheme.eq_ignore_ascii_case("https") {
        return Ok(false);
    }
    if scheme.eq_ignore_ascii_case("http") && host_is_loopback(authority) {
        return Ok(true);
    }
    Err(field("beacon.url", "must use https"))
}

fn host_is_loopback(authority: &str) -> bool {
    let host = if let Some(rest) = authority.strip_prefix('[') {
        rest.split(']').next().unwrap_or_default()
    } else {
        authority.split(':').next().unwrap_or_default()
    };
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn agent(timeout: Duration, allow_http: bool) -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .https_only(!allow_http)
        .max_redirects(0)
        .proxy(None)
        .build()
        .into()
}

fn redact_url(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return "beacon-url-redacted".to_string();
    };
    if scheme.is_empty() {
        return "beacon-url-redacted".to_string();
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = authority.rsplit('@').next().unwrap_or_default();
    if host.is_empty() {
        return "beacon-url-redacted".to_string();
    }
    format!("{scheme}://{host}")
}

fn render_fetch_error(url: &str, error: &ureq::Error) -> String {
    match error {
        ureq::Error::BadUri(_) => "bad uri".to_string(),
        ureq::Error::RequireHttpsOnly(_) => "configured for https only".to_string(),
        other => other.to_string().replace(url, &redact_url(url)),
    }
}

fn get(url: &str, timeout: Duration, allow_http: bool) -> std::result::Result<Vec<u8>, FetchError> {
    let agent = agent(timeout, allow_http);
    match agent.get(url).call() {
        Ok(mut response) => response
            .body_mut()
            .with_config()
            .limit(MAX_BEACON_BYTES + 1)
            .read_to_vec()
            .map_err(|error| FetchError::Other(format!("read {}: {error}", redact_url(url)))),
        Err(ureq::Error::StatusCode(code)) if code == 404 || code == 425 => {
            Err(FetchError::NotFound)
        }
        Err(error) => Err(FetchError::Other(format!(
            "{}: {}",
            redact_url(url),
            render_fetch_error(url, &error)
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_disables_redirects_and_env_proxy() {
        let agent = agent(Duration::from_secs(1), false);
        assert_eq!(agent.config().max_redirects(), 0);
        assert!(agent.config().proxy().is_none());
        assert!(agent.config().https_only());
    }

    #[test]
    fn freshness_refuses_when_expected_round_unknown() {
        let err = check_freshness(7, None).unwrap_err().to_string();
        assert!(err.contains("beacon.freshness"), "{err}");
    }

    #[test]
    fn freshness_accepts_within_lag() {
        assert!(check_freshness(10, Some(14)).is_ok());
        assert!(check_freshness(10, Some(10)).is_ok());
        assert!(check_freshness(u64::MAX - 1, Some(u64::MAX)).is_ok());
    }

    #[test]
    fn freshness_rejects_beyond_lag() {
        let err = check_freshness(10, Some(15)).unwrap_err().to_string();
        assert!(err.contains("beacon.freshness"), "{err}");
    }

    #[test]
    fn schedule_none_before_genesis_and_some_at_genesis() {
        let schedule = drand::Schedule::new(1_700_000_100, std::num::NonZeroU32::new(3).unwrap());
        let before = schedule.round_at(UnixTime::from_secs(1_700_000_099));
        assert_eq!(before, None);
        let err = check_freshness(1, before).unwrap_err().to_string();
        assert!(err.contains("beacon.freshness"), "{err}");
        let at = schedule.round_at(UnixTime::from_secs(1_700_000_100));
        assert_eq!(at, Some(1));
        assert!(check_freshness(1, at).is_ok());
    }

    #[test]
    fn redact_url_strips_userinfo_path_query_and_fragment() {
        assert_eq!(
            redact_url("https://user:pass@host:8443/path?token=x#frag"),
            "https://host:8443"
        );
        assert_eq!(
            redact_url("http://127.0.0.1:8080/abc?token=x"),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            redact_url("https://api.drand.sh/abc/public/latest"),
            "https://api.drand.sh"
        );
    }

    #[test]
    fn redact_url_keeps_ipv6_authority() {
        assert_eq!(
            redact_url("https://user:pass@[::1]:8443/p?q=1"),
            "https://[::1]:8443"
        );
        assert_eq!(
            redact_url("https://[2001:db8::1]/p"),
            "https://[2001:db8::1]"
        );
    }

    #[test]
    fn redact_url_garbage_falls_back_without_leaking() {
        for input in [
            "not-a-url-secret",
            "https://user:pass@",
            "://host/path-secret",
            "",
            "https://user:pass@/path?token=x",
        ] {
            let out = redact_url(input);
            assert_eq!(out, "beacon-url-redacted", "{input}");
            assert!(!out.contains("secret"), "{input}");
            assert!(!out.contains("pass"), "{input}");
        }
    }

    #[test]
    fn agent_allows_http_only_when_flagged() {
        let agent = agent(Duration::from_secs(1), true);
        assert_eq!(agent.config().max_redirects(), 0);
        assert!(agent.config().proxy().is_none());
        assert!(!agent.config().https_only());
    }
}
