use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, NewAccount,
    NewOrder, OrderStatus, RetryPolicy,
};
use rcgen::{CertificateParams, DnType, KeyPair, PKCS_ECDSA_P256_SHA256};
use reqwest::Client;
use serde::Deserialize;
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
            directory_url,
            contact_email,
            creds_path: data_dir.join("acme_account.json"),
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
            let _ = std::fs::set_permissions(&self.creds_path, std::fs::Permissions::from_mode(0o600));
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
        while tokio::time::Instant::now() < deadline {
            if let Ok(found) = self.query_cloudflare_doh_txt(fqdn).await
                && expected_values.iter().all(|exp| found.iter().any(|f| f == exp))
            {
                debug!(%fqdn, "Cloudflare DoH confirmed ACME TXT propagation");
                return;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        warn!(%fqdn, "DoH check did not confirm TXT before timeout; proceeding with ACME challenge");
    }

    async fn query_cloudflare_doh_txt(&self, fqdn: &str) -> Result<Vec<String>> {
        #[derive(Deserialize)]
        struct DohResp {
            #[serde(rename = "Answer", default)]
            answer: Vec<DohAnswer>,
        }
        #[derive(Deserialize)]
        struct DohAnswer {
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
            .into_iter()
            .map(|a| a.data.trim().trim_matches('"').to_string())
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

        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .context("failed generating ECDSA P-256 keypair")?;
        let params = CertificateParams::new(domains)?;
        let csr = params.serialize_request(&key_pair)?;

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

pub fn extract_leaf_not_after(cert_pem: &str) -> Option<u64> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(cert_pem.as_bytes()).ok()?;
    let (_, cert) = x509_parser::parse_x509_certificate(&pem.contents).ok()?;
    let ts = cert.validity().not_after.timestamp();
    u64::try_from(ts).ok()
}

/// Self-signed ECDSA P-256 issuer for automated tests and offline development (`MOCK_ACME=true`).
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
        params
            .distinguished_name
            .push(DnType::CommonName, hostname);
        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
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
