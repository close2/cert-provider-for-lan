use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, NewAccount,
    NewOrder, OrderStatus, RetryPolicy,
};
use rcgen::{
    CertificateParams, CertificateSigningRequest, DistinguishedName, DnType, KeyPair,
    PKCS_ECDSA_P384_SHA384,
};
use reqwest::Client;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

use crate::db::TxtRecordEntry;
use crate::dns::DnsProvider;

#[derive(Clone, Debug)]
pub struct IssuedCert {
    pub cert_pem: String,
    pub key_pem: String,
    pub expires_at: u64,
    pub wildcard: bool,
}

#[async_trait]
pub trait CertIssuer: Send + Sync {
    async fn issue_cert(
        &self,
        subdomain: &str,
        hostname: &str,
        wildcard: bool,
        dns: &dyn DnsProvider,
        txt_ring: &mut Vec<TxtRecordEntry>,
    ) -> Result<IssuedCert>;
}

pub struct LetsEncryptIssuer {
    directory_url: String,
    contact_email: Option<String>,
    creds_path: PathBuf,
    dns_propagation_wait: Duration,
    account_lock: Mutex<Option<Account>>,
    doh_client: Client,
}

impl LetsEncryptIssuer {
    pub fn new(
        directory_url: String,
        contact_email: Option<String>,
        data_dir: &Path,
        dns_propagation_wait_secs: u64,
    ) -> Result<Self> {
        let doh_client = Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .context("failed to build DoH client")?;
        Ok(Self {
            creds_path: acme_account_path(data_dir, &directory_url),
            directory_url,
            contact_email,
            dns_propagation_wait: Duration::from_secs(dns_propagation_wait_secs),
            account_lock: Mutex::new(None),
            doh_client,
        })
    }

    async fn get_account(&self) -> Result<Account> {
        let mut guard = self.account_lock.lock().await;
        if let Some(acc) = guard.as_ref() {
            return Ok(acc.clone());
        }

        if self.creds_path.exists() {
            let raw = tokio::fs::read_to_string(&self.creds_path)
                .await
                .with_context(|| format!("failed reading {}", self.creds_path.display()))?;
            let creds: AccountCredentials =
                serde_json::from_str(&raw).context("failed parsing acme_account.json")?;
            let acc = Account::builder()?
                .from_credentials(creds)
                .await
                .context("failed loading ACME account from credentials")?;
            *guard = Some(acc.clone());
            return Ok(acc);
        }

        if let Some(parent) = self.creds_path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let contact_str;
        let contacts: Vec<&str> = match self.contact_email.as_deref() {
            Some(email) => {
                contact_str = format!("mailto:{email}");
                vec![contact_str.as_str()]
            }
            None => Vec::new(),
        };

        let (acc, creds) = Account::builder()?
            .create(
                &NewAccount {
                    contact: &contacts,
                    terms_of_service_agreed: true,
                    only_return_existing: false,
                },
                self.directory_url.clone(),
                None,
            )
            .await
            .context("failed creating ACME account")?;

        let serialized = serde_json::to_string_pretty(&creds)?;
        tokio::fs::write(&self.creds_path, &serialized).await?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ =
                std::fs::set_permissions(&self.creds_path, std::fs::Permissions::from_mode(0o600));
        }
        info!(path = %self.creds_path.display(), directory = %self.directory_url, "created ACME account");
        *guard = Some(acc.clone());
        Ok(acc)
    }

    async fn wait_for_doh_txt(&self, fqdn: &str, expected_values: &[String]) {
        if self.dns_propagation_wait.is_zero() {
            return;
        }
        tokio::time::sleep(self.dns_propagation_wait).await;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        let mut last_found: Option<Vec<String>> = None;
        let mut last_err: Option<String> = None;

        while tokio::time::Instant::now() < deadline {
            match self.query_cloudflare_doh_txt(fqdn).await {
                Ok(found) => {
                    if expected_values
                        .iter()
                        .all(|exp| found.iter().any(|f| f == exp))
                    {
                        debug!(%fqdn, "Cloudflare DoH confirmed ACME TXT propagation");
                        return;
                    }
                    debug!(%fqdn, ?found, ?expected_values, "Cloudflare DoH TXT not yet matching");
                    last_found = Some(found);
                    last_err = None;
                }
                Err(err) => {
                    let msg = format!("{err:#}");
                    debug!(%fqdn, err = %msg, "Cloudflare DoH TXT query failed");
                    last_err = Some(msg);
                }
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        warn!(
            %fqdn,
            ?last_found,
            ?last_err,
            "DoH check did not confirm TXT before timeout; proceeding with ACME challenge"
        );
    }

    async fn query_cloudflare_doh_txt(&self, fqdn: &str) -> Result<Vec<String>> {
        #[derive(Deserialize)]
        struct DohResp {
            #[serde(rename = "Answer", default)]
            answer: Option<Vec<DohAnswer>>,
        }
        #[derive(Deserialize)]
        struct DohAnswer {
            #[serde(rename = "type", default)]
            record_type: u16,
            data: String,
        }

        let resp = self
            .doh_client
            .get("https://cloudflare-dns.com/dns-query")
            .header("Accept", "application/dns-json")
            .query(&[("name", fqdn), ("type", "TXT")])
            .send()
            .await?
            .error_for_status()?
            .json::<DohResp>()
            .await?;

        Ok(resp
            .answer
            .unwrap_or_default()
            .into_iter()
            .filter(|a| a.record_type == 0 || a.record_type == 16)
            .map(|a| parse_doh_txt_data(&a.data))
            .collect())
    }
}

#[async_trait]
impl CertIssuer for LetsEncryptIssuer {
    async fn issue_cert(
        &self,
        subdomain: &str,
        hostname: &str,
        wildcard: bool,
        dns: &dyn DnsProvider,
        txt_ring: &mut Vec<TxtRecordEntry>,
    ) -> Result<IssuedCert> {
        let account = self.get_account().await?;

        let mut domains = vec![hostname.to_string()];
        if wildcard {
            domains.push(format!("*.{hostname}"));
        }
        let identifiers: Vec<Identifier> = domains.iter().cloned().map(Identifier::Dns).collect();
        let mut order = account
            .new_order(&NewOrder::new(&identifiers))
            .await
            .context("failed creating ACME order")?;

        let mut challenge_urls: Vec<String> = Vec::new();
        let mut expected_txts: Vec<String> = Vec::new();
        {
            let mut authzs = order.authorizations();
            while let Some(res) = authzs.next().await {
                let mut authz = res.context("failed fetching ACME authorization")?;
                if authz.status == AuthorizationStatus::Valid {
                    continue;
                }
                let challenge = authz
                    .challenge(ChallengeType::Dns01)
                    .ok_or_else(|| anyhow::anyhow!("ACME server offered no dns-01 challenge"))?;
                let txt_value = challenge.key_authorization().dns_value();
                dns.push_acme_txt(subdomain, &txt_value, txt_ring).await?;
                expected_txts.push(txt_value);
                challenge_urls.push(challenge.url.to_string());
            }
        }

        if !expected_txts.is_empty() {
            let chal_fqdn = dns.challenge_fqdn_for(subdomain);
            self.wait_for_doh_txt(&chal_fqdn, &expected_txts).await;

            // Notify ACME server that challenges are ready
            let mut authzs = order.authorizations();
            while let Some(res) = authzs.next().await {
                let mut authz = res?;
                if authz.status == AuthorizationStatus::Valid {
                    continue;
                }
                if let Some(mut challenge) = authz.challenge(ChallengeType::Dns01)
                    && challenge_urls.iter().any(|u| u == &challenge.url)
                {
                    challenge
                        .set_ready()
                        .await
                        .context("failed setting dns-01 challenge ready")?;
                }
            }
        }

        let status = order
            .poll_ready(&RetryPolicy::default())
            .await
            .context("failed polling ACME order readiness")?;
        if status != OrderStatus::Ready {
            let _ = dns.clear_acme_txt(subdomain, txt_ring).await;
            bail!("ACME order failed to become ready (status: {status:?})");
        }

        let (key_pair, csr) = build_p384_csr(domains)?;

        order
            .finalize_csr(csr.der())
            .await
            .context("failed finalizing ACME CSR")?;
        let cert_pem = order
            .poll_certificate(&RetryPolicy::default())
            .await
            .context("failed downloading ACME certificate chain")?;

        if let Err(err) = dns.clear_acme_txt(subdomain, txt_ring).await {
            warn!(%err, %subdomain, "failed cleaning up ACME TXT records after issuance");
        }

        let expires_at = extract_leaf_not_after(&cert_pem).unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
                + 90 * 86400
        });

        Ok(IssuedCert {
            cert_pem,
            key_pem: key_pair.serialize_pem(),
            expires_at,
            wildcard,
        })
    }
}

pub fn acme_account_path(data_dir: &Path, directory_url: &str) -> PathBuf {
    let digest = Sha256::digest(directory_url.trim().as_bytes());
    let mut prefix = String::with_capacity(16);
    for b in &digest[..8] {
        prefix.push_str(&format!("{b:02x}"));
    }
    data_dir.join(format!("acme_account_{prefix}.json"))
}

pub fn build_p384_csr(domains: Vec<String>) -> Result<(KeyPair, CertificateSigningRequest)> {
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)
        .context("failed generating ECDSA P-384 keypair")?;
    let mut params = CertificateParams::new(domains)?;
    // Clear rcgen's default CN ("rcgen self signed cert"), which Let's Encrypt rejects as badCSR.
    params.distinguished_name = DistinguishedName::new();
    let csr = params.serialize_request(&key_pair)?;
    Ok((key_pair, csr))
}

/// Parses RFC 1035 character-string TXT RDATA returned by Cloudflare DoH JSON API,
/// concatenating quoted segments (e.g. `"part1" "part2"` -> `part1part2`) and unescaping `\"`/`\\`.
pub fn parse_doh_txt_data(raw: &str) -> String {
    let trimmed = raw.trim();
    if !trimmed.contains('"') {
        return trimmed.to_string();
    }
    let mut out = String::with_capacity(trimmed.len());
    let mut chars = trimmed.chars();
    let mut in_quotes = false;
    while let Some(c) = chars.next() {
        match c {
            '"' => in_quotes = !in_quotes,
            '\\' if in_quotes => {
                if let Some(escaped) = chars.next() {
                    out.push(escaped);
                }
            }
            c if in_quotes => out.push(c),
            _ => {}
        }
    }
    out
}

pub fn extract_leaf_not_after(cert_pem: &str) -> Option<u64> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(cert_pem.as_bytes()).ok()?;
    let (_, cert) = x509_parser::parse_x509_certificate(&pem.contents).ok()?;
    let ts = cert.validity().not_after.timestamp();
    u64::try_from(ts).ok()
}

/// Self-signed ECDSA P-384 issuer for automated tests and offline development (`MOCK_ACME=true`).
pub struct MockCertIssuer {
    pub delay: Duration,
}

impl MockCertIssuer {
    pub fn new(delay: Duration) -> Self {
        Self { delay }
    }
}

#[async_trait]
impl CertIssuer for MockCertIssuer {
    async fn issue_cert(
        &self,
        subdomain: &str,
        hostname: &str,
        wildcard: bool,
        dns: &dyn DnsProvider,
        txt_ring: &mut Vec<TxtRecordEntry>,
    ) -> Result<IssuedCert> {
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        // Exercise TXT push & cleanup path even in mock mode
        let dummy_txt = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        dns.push_acme_txt(subdomain, dummy_txt, txt_ring).await?;
        dns.clear_acme_txt(subdomain, txt_ring).await?;

        let mut domains = vec![hostname.to_string()];
        if wildcard {
            domains.push(format!("*.{hostname}"));
        }
        let mut params = CertificateParams::new(domains)?;
        params.distinguished_name.push(DnType::CommonName, hostname);
        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)?;
        let cert = params.self_signed(&key_pair)?;
        let cert_pem = cert.pem();
        let expires_at = extract_leaf_not_after(&cert_pem).unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
                + 90 * 86400
        });
        Ok(IssuedCert {
            cert_pem,
            key_pem: key_pair.serialize_pem(),
            expires_at,
            wildcard,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_parser::extensions::GeneralName;
    use x509_parser::prelude::{FromDer, ParsedExtension, X509CertificationRequest};

    #[test]
    fn csr_has_empty_subject_and_valid_sans() {
        let domains = vec![
            "quiet-otter.iot.hexe.monster".to_string(),
            "*.quiet-otter.iot.hexe.monster".to_string(),
        ];
        let (kp, csr) = build_p384_csr(domains).unwrap();
        assert_eq!(kp.algorithm(), &PKCS_ECDSA_P384_SHA384);
        let (_, parsed) = X509CertificationRequest::from_der(csr.der()).unwrap();
        assert_eq!(
            parsed.signature_algorithm.algorithm.to_id_string(),
            "1.2.840.10045.4.3.3"
        );
        assert_eq!(
            parsed
                .certification_request_info
                .subject
                .iter_common_name()
                .count(),
            0
        );

        let san_ext = parsed
            .requested_extensions()
            .expect("missing requestedExtensions")
            .find_map(|ext| match ext {
                ParsedExtension::SubjectAlternativeName(san) => Some(san),
                _ => None,
            })
            .expect("missing SAN extension");

        let dns_names: Vec<&str> = san_ext
            .general_names
            .iter()
            .filter_map(|gn| match gn {
                GeneralName::DNSName(name) => Some(*name),
                _ => None,
            })
            .collect();
        assert_eq!(
            dns_names,
            vec![
                "quiet-otter.iot.hexe.monster",
                "*.quiet-otter.iot.hexe.monster"
            ]
        );
    }

    #[test]
    fn account_path_separates_staging_and_production() {
        let dir = Path::new("/data");
        let staging = acme_account_path(
            dir,
            "https://acme-staging-v02.api.letsencrypt.org/directory",
        );
        let prod = acme_account_path(dir, "https://acme-v02.api.letsencrypt.org/directory");
        assert_ne!(staging, prod);
        assert!(staging.starts_with(dir));
        assert!(prod.starts_with(dir));
    }

    #[test]
    fn parses_doh_txt_formats() {
        assert_eq!(parse_doh_txt_data("\"abc123_-xyz\""), "abc123_-xyz");
        assert_eq!(parse_doh_txt_data("\"part1\" \"part2\""), "part1part2");
        assert_eq!(parse_doh_txt_data("plain-value"), "plain-value");
    }
}
