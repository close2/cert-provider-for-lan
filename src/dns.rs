use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tracing::{debug, warn};

use crate::db::TxtRecordEntry;

const MAX_TXT_RING: usize = 2;

/// Validates an ACME `dns-01` TXT challenge value (43 unpadded base64url chars of SHA-256).
pub fn validate_acme_txt(txt: &str) -> bool {
    txt.len() == 43
        && txt
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// FQDN of the ACME `dns-01` challenge TXT record for `hostname`.
pub fn challenge_fqdn_for(hostname: &str) -> String {
    format!("_acme-challenge.{hostname}")
}

/// DNS backend. All record operations take the account's fully-qualified hostname
/// (`<subdomain>.<one of base_domains()>`) and must refuse anything outside the
/// configured base domains.
#[async_trait]
pub trait DnsProvider: Send + Sync {
    /// All configured base domains; the first entry is the default `BASE_DOMAIN`.
    fn base_domains(&self) -> &[String];

    /// The default `BASE_DOMAIN`.
    fn base_domain(&self) -> &str {
        &self.base_domains()[0]
    }

    async fn sync_ip(
        &self,
        hostname: &str,
        ip: IpAddr,
        wildcard: bool,
        host_record_id: &mut Option<String>,
        wildcard_record_id: &mut Option<String>,
    ) -> Result<()>;

    async fn push_acme_txt(
        &self,
        hostname: &str,
        txt: &str,
        ring: &mut Vec<TxtRecordEntry>,
    ) -> Result<()>;

    async fn clear_acme_txt(&self, hostname: &str, ring: &mut Vec<TxtRecordEntry>) -> Result<()>;

    async fn delete_host_records(
        &self,
        hostname: &str,
        host_record_id: Option<&str>,
        wildcard_record_id: Option<&str>,
        ring: &[TxtRecordEntry],
    ) -> Result<()>;
}

/// Ensures a DNS record name stays strictly inside `.<base_domain>`.
pub fn ensure_within_base_domain(fqdn: &str, base_domain: &str) -> Result<()> {
    let fqdn_lc = fqdn.trim_end_matches('.').to_ascii_lowercase();
    let base_lc = base_domain.trim_end_matches('.').to_ascii_lowercase();
    let required_suffix = format!(".{base_lc}");
    if !fqdn_lc.ends_with(&required_suffix) || fqdn_lc.len() <= required_suffix.len() {
        bail!("refusing DNS operation on '{fqdn}' outside BASE_DOMAIN '{base_domain}'");
    }
    Ok(())
}

/// Ensures every DNS record name modified or deleted stays strictly inside one of the
/// configured base domains (`BASE_DOMAIN` + `EXTRA_BASE_DOMAINS`).
pub fn ensure_within_base_domains(fqdn: &str, base_domains: &[String]) -> Result<()> {
    if base_domains
        .iter()
        .any(|d| ensure_within_base_domain(fqdn, d).is_ok())
    {
        return Ok(());
    }
    bail!(
        "refusing DNS operation on '{fqdn}' outside configured base domains [{}]",
        base_domains.join(", ")
    );
}

pub struct CloudflareDns {
    client: Client,
    api_base: String,
    api_token: String,
    zone_id: String,
    base_domains: Vec<String>,
}

#[derive(Deserialize)]
struct CfResponse<T> {
    success: bool,
    #[serde(default)]
    errors: Vec<CfError>,
    result: Option<T>,
}

#[derive(Deserialize, Debug)]
struct CfError {
    code: i64,
    message: String,
}

impl std::fmt::Display for CfError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}] {}", self.code, self.message)
    }
}

#[derive(Deserialize, Debug)]
struct CfDnsRecord {
    id: String,
    #[allow(dead_code)]
    name: String,
    #[serde(rename = "type")]
    #[allow(dead_code)]
    record_type: String,
    #[allow(dead_code)]
    content: String,
}

#[derive(Serialize)]
struct CfUpsertRecord<'a> {
    #[serde(rename = "type")]
    record_type: &'a str,
    name: &'a str,
    content: &'a str,
    ttl: u32,
    proxied: bool,
}

impl CloudflareDns {
    pub fn new(api_token: String, zone_id: String, base_domain: String) -> Result<Self> {
        Self::with_api_base(
            "https://api.cloudflare.com/client/v4".to_string(),
            api_token,
            zone_id,
            base_domain,
        )
    }

    pub fn with_api_base(
        api_base: String,
        api_token: String,
        zone_id: String,
        base_domain: String,
    ) -> Result<Self> {
        let client = Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .context("failed to build Cloudflare HTTP client")?;
        Ok(Self {
            client,
            api_base: api_base.trim_end_matches('/').to_string(),
            api_token,
            zone_id,
            base_domains: vec![base_domain],
        })
    }

    /// Additional base domains (same Cloudflare zone) accounts may be placed under.
    pub fn with_extra_domains(mut self, extra: impl IntoIterator<Item = String>) -> Self {
        self.base_domains.extend(extra);
        self
    }

    async fn upsert_address_record(
        &self,
        fqdn: &str,
        ip: IpAddr,
        record_id: &mut Option<String>,
    ) -> Result<()> {
        ensure_within_base_domains(fqdn, &self.base_domains)?;
        let record_type = match ip {
            IpAddr::V4(_) => "A",
            IpAddr::V6(_) => "AAAA",
        };
        let content = ip.to_string();
        let payload = CfUpsertRecord {
            record_type,
            name: fqdn,
            content: &content,
            ttl: 60,
            proxied: false,
        };

        if let Some(id) = record_id.as_deref() {
            let url = format!("{}/zones/{}/dns_records/{id}", self.api_base, self.zone_id);
            let resp = self
                .client
                .put(&url)
                .bearer_auth(&self.api_token)
                .json(&payload)
                .send()
                .await
                .context("Cloudflare PUT dns_record request failed")?;
            if resp.status().as_u16() == 404 {
                *record_id = None;
            } else {
                let parsed = parse_cf_response::<CfDnsRecord>(resp).await?;
                *record_id = Some(parsed.id);
                return Ok(());
            }
        }

        // Check if a record for this FQDN already exists (e.g. if state lost an ID)
        let existing = self.list_records_by_name(fqdn, None).await?;
        if let Some(first) = existing.first() {
            let url = format!(
                "{}/zones/{}/dns_records/{}",
                self.api_base, self.zone_id, first.id
            );
            let resp = self
                .client
                .put(&url)
                .bearer_auth(&self.api_token)
                .json(&payload)
                .send()
                .await?;
            let parsed = parse_cf_response::<CfDnsRecord>(resp).await?;
            *record_id = Some(parsed.id);
            for stray in existing.iter().skip(1) {
                self.delete_record_id(&stray.id).await?;
            }
            return Ok(());
        }

        let created = self.create_record(&payload).await?;
        *record_id = Some(created.id);
        Ok(())
    }

    async fn create_record(&self, payload: &CfUpsertRecord<'_>) -> Result<CfDnsRecord> {
        ensure_within_base_domains(payload.name, &self.base_domains)?;
        let url = format!("{}/zones/{}/dns_records", self.api_base, self.zone_id);
        let resp = self
            .client
            .post(&url)
            .bearer_auth(&self.api_token)
            .json(payload)
            .send()
            .await
            .context("Cloudflare POST dns_record request failed")?;
        parse_cf_response(resp).await
    }

    async fn list_records_by_name(
        &self,
        fqdn: &str,
        record_type: Option<&str>,
    ) -> Result<Vec<CfDnsRecord>> {
        ensure_within_base_domains(fqdn, &self.base_domains)?;
        let url = format!("{}/zones/{}/dns_records", self.api_base, self.zone_id);
        let mut req = self
            .client
            .get(&url)
            .bearer_auth(&self.api_token)
            .query(&[("name", fqdn), ("per_page", "100")]);
        if let Some(rt) = record_type {
            req = req.query(&[("type", rt)]);
        }
        let resp = req
            .send()
            .await
            .context("Cloudflare GET dns_records failed")?;
        parse_cf_response(resp).await
    }

    async fn delete_record_id(&self, record_id: &str) -> Result<()> {
        let url = format!(
            "{}/zones/{}/dns_records/{record_id}",
            self.api_base, self.zone_id
        );
        let resp = self
            .client
            .delete(&url)
            .bearer_auth(&self.api_token)
            .send()
            .await
            .context("Cloudflare DELETE dns_record failed")?;
        if resp.status().as_u16() == 404 {
            return Ok(());
        }
        let _: serde_json::Value = parse_cf_response(resp).await?;
        Ok(())
    }
}

async fn parse_cf_response<T: for<'de> Deserialize<'de>>(resp: reqwest::Response) -> Result<T> {
    let status = resp.status();
    let text = resp
        .text()
        .await
        .context("failed reading Cloudflare body")?;
    let parsed: CfResponse<T> = serde_json::from_str(&text)
        .with_context(|| format!("invalid Cloudflare JSON (status {status}): {text}"))?;
    if !status.is_success() || !parsed.success {
        let errs: Vec<String> = parsed.errors.iter().map(ToString::to_string).collect();
        bail!(
            "Cloudflare API error (status {status}): {}",
            errs.join(", ")
        );
    }
    parsed
        .result
        .ok_or_else(|| anyhow::anyhow!("Cloudflare API returned success without result"))
}

#[async_trait]
impl DnsProvider for CloudflareDns {
    fn base_domains(&self) -> &[String] {
        &self.base_domains
    }

    async fn sync_ip(
        &self,
        hostname: &str,
        ip: IpAddr,
        wildcard: bool,
        host_record_id: &mut Option<String>,
        wildcard_record_id: &mut Option<String>,
    ) -> Result<()> {
        let host_fqdn = hostname.to_string();
        self.upsert_address_record(&host_fqdn, ip, host_record_id)
            .await?;

        let wild_fqdn = format!("*.{host_fqdn}");
        if wildcard {
            self.upsert_address_record(&wild_fqdn, ip, wildcard_record_id)
                .await?;
        } else if let Some(old_id) = wildcard_record_id.take() {
            self.delete_record_id(&old_id).await?;
        }
        Ok(())
    }

    async fn push_acme_txt(
        &self,
        hostname: &str,
        txt: &str,
        ring: &mut Vec<TxtRecordEntry>,
    ) -> Result<()> {
        if !validate_acme_txt(txt) {
            bail!("invalid ACME TXT value");
        }
        let fqdn = challenge_fqdn_for(hostname);
        ensure_within_base_domains(&fqdn, &self.base_domains)?;

        // Avoid duplicating identical value
        if ring.iter().any(|e| e.value == txt) {
            debug!(%fqdn, "TXT challenge value already present");
            return Ok(());
        }

        // Rolling 2-record buffer (base + wildcard can require 2 simultaneous TXT records)
        while ring.len() >= MAX_TXT_RING {
            let evicted = ring.remove(0);
            if let Err(err) = self.delete_record_id(&evicted.record_id).await {
                warn!(%err, record_id=%evicted.record_id, "failed evicting old TXT record");
            }
        }

        let quoted = format!("\"{txt}\"");
        let payload = CfUpsertRecord {
            record_type: "TXT",
            name: &fqdn,
            content: &quoted,
            ttl: 60,
            proxied: false,
        };
        let created = self.create_record(&payload).await?;
        ring.push(TxtRecordEntry {
            record_id: created.id,
            value: txt.to_string(),
        });
        Ok(())
    }

    async fn clear_acme_txt(&self, hostname: &str, ring: &mut Vec<TxtRecordEntry>) -> Result<()> {
        let fqdn = challenge_fqdn_for(hostname);
        ensure_within_base_domains(&fqdn, &self.base_domains)?;
        for entry in ring.drain(..) {
            self.delete_record_id(&entry.record_id).await?;
        }
        for stray in self.list_records_by_name(&fqdn, Some("TXT")).await? {
            self.delete_record_id(&stray.id).await?;
        }
        Ok(())
    }

    async fn delete_host_records(
        &self,
        hostname: &str,
        host_record_id: Option<&str>,
        wildcard_record_id: Option<&str>,
        ring: &[TxtRecordEntry],
    ) -> Result<()> {
        let host_fqdn = hostname.to_string();
        let wild_fqdn = format!("*.{host_fqdn}");
        let chal_fqdn = challenge_fqdn_for(hostname);
        ensure_within_base_domains(&host_fqdn, &self.base_domains)?;
        ensure_within_base_domains(&wild_fqdn, &self.base_domains)?;
        ensure_within_base_domains(&chal_fqdn, &self.base_domains)?;

        if let Some(id) = host_record_id {
            self.delete_record_id(id).await?;
        }
        if let Some(id) = wildcard_record_id {
            self.delete_record_id(id).await?;
        }
        for entry in ring {
            self.delete_record_id(&entry.record_id).await?;
        }

        for fqdn in [&host_fqdn, &wild_fqdn, &chal_fqdn] {
            for rec in self.list_records_by_name(fqdn, None).await? {
                self.delete_record_id(&rec.id).await?;
            }
        }
        Ok(())
    }
}

/// Thread-safe in-memory DNS mock for local testing and unit tests.
#[derive(Clone, Debug)]
pub struct InMemoryDns {
    base_domains: Vec<String>,
    state: Arc<Mutex<InMemoryDnsState>>,
}

#[derive(Default, Debug)]
pub struct InMemoryDnsState {
    pub next_id: u64,
    pub addresses: HashMap<String, IpAddr>,
    pub txt_records: HashMap<String, Vec<TxtRecordEntry>>,
}

impl InMemoryDns {
    pub fn new(base_domain: impl Into<String>) -> Self {
        Self {
            base_domains: vec![base_domain.into()],
            state: Arc::new(Mutex::new(InMemoryDnsState::default())),
        }
    }

    /// Additional base domains accounts may be placed under.
    pub fn with_extra_domains(mut self, extra: impl IntoIterator<Item = String>) -> Self {
        self.base_domains.extend(extra);
        self
    }

    pub async fn get_address(&self, fqdn: &str) -> Option<IpAddr> {
        self.state.lock().await.addresses.get(fqdn).copied()
    }

    pub async fn get_txt_values(&self, fqdn: &str) -> Vec<String> {
        self.state
            .lock()
            .await
            .txt_records
            .get(fqdn)
            .map(|v| v.iter().map(|e| e.value.clone()).collect())
            .unwrap_or_default()
    }
}

#[async_trait]
impl DnsProvider for InMemoryDns {
    fn base_domains(&self) -> &[String] {
        &self.base_domains
    }

    async fn sync_ip(
        &self,
        hostname: &str,
        ip: IpAddr,
        wildcard: bool,
        host_record_id: &mut Option<String>,
        wildcard_record_id: &mut Option<String>,
    ) -> Result<()> {
        let host_fqdn = hostname.to_string();
        let wild_fqdn = format!("*.{host_fqdn}");
        ensure_within_base_domains(&host_fqdn, &self.base_domains)?;
        ensure_within_base_domains(&wild_fqdn, &self.base_domains)?;

        let mut st = self.state.lock().await;
        st.addresses.insert(host_fqdn.clone(), ip);
        if host_record_id.is_none() {
            st.next_id += 1;
            *host_record_id = Some(format!("mock-host-{}", st.next_id));
        }
        if wildcard {
            st.addresses.insert(wild_fqdn, ip);
            if wildcard_record_id.is_none() {
                st.next_id += 1;
                *wildcard_record_id = Some(format!("mock-wild-{}", st.next_id));
            }
        } else {
            st.addresses.remove(&wild_fqdn);
            *wildcard_record_id = None;
        }
        Ok(())
    }

    async fn push_acme_txt(
        &self,
        hostname: &str,
        txt: &str,
        ring: &mut Vec<TxtRecordEntry>,
    ) -> Result<()> {
        if !validate_acme_txt(txt) {
            bail!("invalid ACME TXT value");
        }
        let fqdn = challenge_fqdn_for(hostname);
        ensure_within_base_domains(&fqdn, &self.base_domains)?;

        let mut st = self.state.lock().await;
        if ring.iter().any(|e| e.value == txt) {
            return Ok(());
        }
        while ring.len() >= MAX_TXT_RING {
            let evicted = ring.remove(0);
            if let Some(entries) = st.txt_records.get_mut(&fqdn) {
                entries.retain(|e| e.record_id != evicted.record_id);
            }
        }
        st.next_id += 1;
        let entry = TxtRecordEntry {
            record_id: format!("mock-txt-{}", st.next_id),
            value: txt.to_string(),
        };
        ring.push(entry.clone());
        st.txt_records.entry(fqdn).or_default().push(entry);
        Ok(())
    }

    async fn clear_acme_txt(&self, hostname: &str, ring: &mut Vec<TxtRecordEntry>) -> Result<()> {
        let fqdn = challenge_fqdn_for(hostname);
        ensure_within_base_domains(&fqdn, &self.base_domains)?;
        ring.clear();
        self.state.lock().await.txt_records.remove(&fqdn);
        Ok(())
    }

    async fn delete_host_records(
        &self,
        hostname: &str,
        _host_record_id: Option<&str>,
        _wildcard_record_id: Option<&str>,
        _ring: &[TxtRecordEntry],
    ) -> Result<()> {
        let host_fqdn = hostname.to_string();
        let wild_fqdn = format!("*.{host_fqdn}");
        let chal_fqdn = challenge_fqdn_for(hostname);
        ensure_within_base_domains(&host_fqdn, &self.base_domains)?;
        ensure_within_base_domains(&wild_fqdn, &self.base_domains)?;
        ensure_within_base_domains(&chal_fqdn, &self.base_domains)?;

        let mut st = self.state.lock().await;
        st.addresses.remove(&host_fqdn);
        st.addresses.remove(&wild_fqdn);
        st.txt_records.remove(&chal_fqdn);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_domain_suffix_guard() {
        assert!(
            ensure_within_base_domain("quiet-otter.iot.hexe.monster", "iot.hexe.monster").is_ok()
        );
        assert!(
            ensure_within_base_domain("*.quiet-otter.iot.hexe.monster", "iot.hexe.monster").is_ok()
        );
        assert!(
            ensure_within_base_domain(
                "_acme-challenge.quiet-otter.iot.hexe.monster",
                "iot.hexe.monster"
            )
            .is_ok()
        );

        // Must reject parent zone, sibling subdomains, and suffix trickery
        assert!(ensure_within_base_domain("iot.hexe.monster", "iot.hexe.monster").is_err());
        assert!(ensure_within_base_domain("hexe.monster", "iot.hexe.monster").is_err());
        assert!(ensure_within_base_domain("www.hexe.monster", "iot.hexe.monster").is_err());
        assert!(ensure_within_base_domain("evil-iot.hexe.monster", "iot.hexe.monster").is_err());
    }

    #[test]
    fn multi_base_domain_suffix_guard() {
        let domains = vec![
            "iot.hexe.monster".to_string(),
            "lan.hexe.monster".to_string(),
        ];
        assert!(ensure_within_base_domains("quiet-otter-1a2b.iot.hexe.monster", &domains).is_ok());
        assert!(ensure_within_base_domains("mqtt.lan.hexe.monster", &domains).is_ok());
        assert!(ensure_within_base_domains("*.mqtt.lan.hexe.monster", &domains).is_ok());
        assert!(
            ensure_within_base_domains("_acme-challenge.mqtt.lan.hexe.monster", &domains).is_ok()
        );
        assert!(ensure_within_base_domains("MQTT.LAN.HEXE.MONSTER.", &domains).is_ok());

        assert!(ensure_within_base_domains("lan.hexe.monster", &domains).is_err());
        assert!(ensure_within_base_domains("iot.hexe.monster", &domains).is_err());
        assert!(ensure_within_base_domains("hexe.monster", &domains).is_err());
        assert!(ensure_within_base_domains("mqtt.wan.hexe.monster", &domains).is_err());
        assert!(ensure_within_base_domains("evil-lan.hexe.monster", &domains).is_err());
        assert!(ensure_within_base_domains("mqtt.lan.hexe.monster.evil.com", &domains).is_err());
        // Only BASE_DOMAIN configured -> extra domain refused
        assert!(ensure_within_base_domains("mqtt.lan.hexe.monster", &domains[..1]).is_err());
    }

    #[tokio::test]
    async fn in_memory_dns_refuses_unconfigured_domain() {
        let dns = InMemoryDns::new("iot.hexe.monster");
        let ip: IpAddr = "192.168.1.2".parse().unwrap();
        let (mut h, mut w) = (None, None);
        assert!(
            dns.sync_ip("mqtt.lan.hexe.monster", ip, false, &mut h, &mut w)
                .await
                .is_err()
        );
        let dns = dns.with_extra_domains(["lan.hexe.monster".to_string()]);
        dns.sync_ip("mqtt.lan.hexe.monster", ip, true, &mut h, &mut w)
            .await
            .unwrap();
        assert_eq!(dns.get_address("*.mqtt.lan.hexe.monster").await, Some(ip));
    }

    #[test]
    fn txt_digest_validation() {
        let valid = "aB3_dE5-gH7_jK9-mN1_pQ3-rS5_tU7-vW9_xY1-zA3";
        assert_eq!(valid.len(), 43);
        assert!(validate_acme_txt(valid));
        assert!(!validate_acme_txt("v=spf1 include:_spf.google.com ~all"));
        assert!(!validate_acme_txt("too-short"));
        assert!(!validate_acme_txt(
            "aB3_dE5-gH7_jK9-mN1_pQ3-rS5_tU7-vW9_xY1-zA="
        ));
    }
}
