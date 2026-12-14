use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};

#[derive(Clone, Debug)]
pub struct Config {
    pub listen_addr: SocketAddr,
    pub data_dir: PathBuf,
    pub base_domain: String,
    /// Additional base domains (same Cloudflare zone) accounts may be registered under.
    pub extra_base_domains: Vec<String>,
    pub cf_api_token: String,
    pub cf_zone_id: String,
    pub admin_token: Option<String>,
    pub default_wildcard: bool,
    pub acme_directory_url: String,
    pub acme_contact_email: Option<String>,
    pub account_ttl_days: u64,
    pub renew_before_days: u64,
    pub max_accounts: usize,
    pub allow_cgnat: bool,
    pub dns_propagation_wait_secs: u64,
    pub sync_cert_wait_secs: u64,
    pub rate_limit_per_min: u32,
    pub mock_acme: bool,
    pub mock_dns: bool,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let listen_addr: SocketAddr = env_or("LISTEN_ADDR", "0.0.0.0:8080")
            .parse()
            .context("invalid LISTEN_ADDR")?;
        let data_dir = PathBuf::from(env_or("DATA_DIR", "/data"));

        let raw_base_domain = std::env::var("BASE_DOMAIN")
            .context("BASE_DOMAIN is required (e.g. iot.hexe.monster)")?;
        let base_domain = normalize_domain(&raw_base_domain).context("invalid BASE_DOMAIN")?;
        let extra_base_domains = parse_domain_list(&env_or("EXTRA_BASE_DOMAINS", ""))
            .context("invalid EXTRA_BASE_DOMAINS")?;
        validate_base_domains(&base_domain, &extra_base_domains)?;

        let mock_dns = parse_bool_env("MOCK_DNS", false)?;
        let mock_acme = parse_bool_env("MOCK_ACME", false)?;

        let cf_api_token = match std::env::var("CF_API_TOKEN") {
            Ok(v) if !v.trim().is_empty() => v.trim().to_string(),
            _ if mock_dns => "mock-cf-token".to_string(),
            _ => bail!("CF_API_TOKEN is required"),
        };
        let cf_zone_id = match std::env::var("CF_ZONE_ID") {
            Ok(v) if !v.trim().is_empty() => v.trim().to_string(),
            _ if mock_dns => "mock-cf-zone".to_string(),
            _ => bail!("CF_ZONE_ID is required"),
        };

        let admin_token = std::env::var("ADMIN_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let default_wildcard = parse_bool_env("DEFAULT_WILDCARD", false)?;
        let acme_directory_url = env_or(
            "ACME_DIRECTORY_URL",
            "https://acme-v02.api.letsencrypt.org/directory",
        );
        let acme_contact_email = std::env::var("ACME_CONTACT_EMAIL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let account_ttl_days = parse_u64_env("ACCOUNT_TTL_DAYS", 730)?;
        let renew_before_days = parse_u64_env("RENEW_BEFORE_DAYS", 30)?;
        let max_accounts = parse_u64_env("MAX_ACCOUNTS", 500)? as usize;
        let allow_cgnat = parse_bool_env("ALLOW_CGNAT", false)?;
        let dns_propagation_wait_secs = parse_u64_env("DNS_PROPAGATION_WAIT_SECS", 5)?;
        let sync_cert_wait_secs = parse_u64_env("SYNC_CERT_WAIT_SECS", 45)?;
        let rate_limit_per_min = parse_u64_env("RATE_LIMIT_PER_MIN", 60)? as u32;

        Ok(Self {
            listen_addr,
            data_dir,
            base_domain,
            extra_base_domains,
            cf_api_token,
            cf_zone_id,
            admin_token,
            default_wildcard,
            acme_directory_url,
            acme_contact_email,
            account_ttl_days,
            renew_before_days,
            max_accounts,
            allow_cgnat,
            dns_propagation_wait_secs,
            sync_cert_wait_secs,
            rate_limit_per_min,
            mock_acme,
            mock_dns,
        })
    }
}

pub fn normalize_domain(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() || !trimmed.contains('.') {
        bail!("'{raw}' is not a valid domain name");
    }
    if trimmed
        .chars()
        .any(|c| !(c.is_ascii_alphanumeric() || c == '-' || c == '.'))
        || trimmed.split('.').any(str::is_empty)
    {
        bail!("domain '{raw}' contains invalid characters or empty labels");
    }
    Ok(trimmed)
}

/// Parses a comma-separated list of domains (empty entries ignored).
pub fn parse_domain_list(raw: &str) -> Result<Vec<String>> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(normalize_domain)
        .collect()
}

/// Rejects duplicate base domains and base domains nested inside one another
/// (which would let a slug/name under one collide with a host under another).
pub fn validate_base_domains(base_domain: &str, extra: &[String]) -> Result<()> {
    let all: Vec<&str> = std::iter::once(base_domain)
        .chain(extra.iter().map(String::as_str))
        .collect();
    for (i, a) in all.iter().enumerate() {
        for b in &all[i + 1..] {
            if a == b {
                bail!("base domain '{a}' is configured more than once");
            }
            if a.ends_with(&format!(".{b}")) || b.ends_with(&format!(".{a}")) {
                bail!("base domains '{a}' and '{b}' must not be nested inside one another");
            }
        }
    }
    Ok(())
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| default.to_string())
}

fn parse_bool_env(key: &str, default: bool) -> Result<bool> {
    match std::env::var(key) {
        Ok(v) if !v.trim().is_empty() => match v.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Ok(true),
            "false" | "0" | "no" => Ok(false),
            other => bail!("invalid boolean value for {key}: {other}"),
        },
        _ => Ok(default),
    }
}

fn parse_u64_env(key: &str, default: u64) -> Result<u64> {
    match std::env::var(key) {
        Ok(v) if !v.trim().is_empty() => v
            .trim()
            .parse::<u64>()
            .with_context(|| format!("invalid integer for {key}")),
        _ => Ok(default),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_list_parsing_and_validation() {
        assert_eq!(
            parse_domain_list(" LAN.hexe.monster. , ,x.example.org").unwrap(),
            vec!["lan.hexe.monster".to_string(), "x.example.org".to_string()]
        );
        assert!(parse_domain_list("").unwrap().is_empty());
        assert!(parse_domain_list("lan.hexe.monster,bad_domain.org").is_err());
        assert!(parse_domain_list("nodot").is_err());

        let base = "iot.hexe.monster";
        assert!(validate_base_domains(base, &[]).is_ok());
        assert!(validate_base_domains(base, &["lan.hexe.monster".into()]).is_ok());
        // duplicates
        assert!(validate_base_domains(base, &["iot.hexe.monster".into()]).is_err());
        assert!(
            validate_base_domains(
                base,
                &["lan.hexe.monster".into(), "lan.hexe.monster".into()]
            )
            .is_err()
        );
        // nesting in either direction
        assert!(validate_base_domains(base, &["x.iot.hexe.monster".into()]).is_err());
        assert!(validate_base_domains(base, &["hexe.monster".into()]).is_err());
        // shared suffix without label boundary is fine
        assert!(validate_base_domains(base, &["xiot.hexe.monster".into()]).is_ok());
    }
}
