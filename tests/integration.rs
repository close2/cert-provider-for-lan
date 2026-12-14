use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::Result;
use async_trait::async_trait;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;

use cert_provider::acme::{CertIssuer, IssuedCert, MockCertIssuer};
use cert_provider::api::{AppState, build_router};
use cert_provider::db::{AccountStore, TxtRecordEntry, now_unix};
use cert_provider::dns::{DnsProvider, InMemoryDns};
use cert_provider::reaper::run_reaper_once;

struct CountingIssuer {
    inner: MockCertIssuer,
    calls: AtomicUsize,
}

impl CountingIssuer {
    fn new(delay: Duration) -> Self {
        Self {
            inner: MockCertIssuer::new(delay),
            calls: AtomicUsize::new(0),
        }
    }

    fn count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl CertIssuer for CountingIssuer {
    async fn issue_cert(
        &self,
        hostname: &str,
        wildcard: bool,
        dns: &dyn DnsProvider,
        txt_ring: &mut Vec<TxtRecordEntry>,
    ) -> Result<IssuedCert> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner
            .issue_cert(hostname, wildcard, dns, txt_ring)
            .await
    }
}

async fn spawn_test_server(
    admin_token: Option<&str>,
    sync_wait: Duration,
    issuer_delay: Duration,
) -> (
    String,
    TempDir,
    Arc<AccountStore>,
    Arc<InMemoryDns>,
    Arc<CountingIssuer>,
) {
    spawn_test_server_with_domains(admin_token, sync_wait, issuer_delay, &[]).await
}

async fn spawn_test_server_with_domains(
    admin_token: Option<&str>,
    sync_wait: Duration,
    issuer_delay: Duration,
    extra_domains: &[&str],
) -> (
    String,
    TempDir,
    Arc<AccountStore>,
    Arc<InMemoryDns>,
    Arc<CountingIssuer>,
) {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(AccountStore::open(&dir.path().join("state.redb")).unwrap());
    let dns = Arc::new(
        InMemoryDns::new("iot.hexe.monster")
            .with_extra_domains(extra_domains.iter().map(|d| d.to_string())),
    );
    let issuer = Arc::new(CountingIssuer::new(issuer_delay));

    let state = AppState::new(
        store.clone(),
        dns.clone(),
        issuer.clone(),
        admin_token.map(str::to_string),
        false,
        30,
        500,
        false,
        sync_wait,
    );
    let app = build_router(state, 1000);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    (format!("http://{addr}"), dir, store, dns, issuer)
}

#[tokio::test]
async fn admin_token_and_ip_validation() {
    let (base, _dir, _store, _dns, _issuer) =
        spawn_test_server(Some("secret-admin"), Duration::from_secs(5), Duration::ZERO).await;
    let client = Client::new();

    // Missing admin token -> 401
    let r = client
        .post(format!("{base}/register/192.168.1.50"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // Wrong admin token -> 401
    let r = client
        .post(format!("{base}/register/192.168.1.50"))
        .bearer_auth("wrong")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // Public IP rejected -> 400
    let r = client
        .post(format!("{base}/register/8.8.8.8"))
        .bearer_auth("secret-admin")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);

    // Valid private IP + admin token -> 201
    let r = client
        .post(format!("{base}/register/192.168.1.50"))
        .bearer_auth("secret-admin")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    let body: Value = r.json().await.unwrap();
    assert!(
        body["hostname"]
            .as_str()
            .unwrap()
            .ends_with(".iot.hexe.monster")
    );
    assert_eq!(body["wildcard"], false);
}

#[tokio::test]
async fn mode_a_cert_lifecycle_ip_change_and_wildcard_upgrade() {
    let (base, _dir, _store, dns, issuer) =
        spawn_test_server(Some("adm"), Duration::from_secs(5), Duration::ZERO).await;
    let client = Client::new();

    let reg: Value = client
        .post(format!("{base}/register"))
        .bearer_auth("adm")
        .json(&json!({ "ip": "192.168.10.20" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let hostname = reg["hostname"].as_str().unwrap().to_string();
    let token = reg["password"].as_str().unwrap().to_string();
    assert_eq!(
        dns.get_address(&hostname).await.unwrap().to_string(),
        "192.168.10.20"
    );

    // First fetch triggers ACME issuance (single cert)
    let r = client
        .get(format!("{base}/v1/cert"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let cert1: Value = r.json().await.unwrap();
    assert_eq!(cert1["wildcard"], false);
    assert!(
        cert1["cert_pem"]
            .as_str()
            .unwrap()
            .contains("BEGIN CERTIFICATE")
    );
    let (_, pem) =
        x509_parser::pem::parse_x509_pem(cert1["cert_pem"].as_str().unwrap().as_bytes()).unwrap();
    let (_, parsed_cert) = x509_parser::parse_x509_certificate(&pem.contents).unwrap();
    assert_eq!(
        parsed_cert.signature_algorithm.algorithm.to_id_string(),
        "1.2.840.10045.4.3.3"
    );
    assert!(
        cert1["key_pem"]
            .as_str()
            .unwrap()
            .contains("BEGIN PRIVATE KEY")
    );
    assert_eq!(issuer.count(), 1);

    // IP change should update DNS but reuse cached cert (NO new ACME issuance!)
    let r = client
        .get(format!("{base}/v1/cert?ip=192.168.10.42"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let cert2: Value = r.json().await.unwrap();
    assert_eq!(cert2["cert_pem"], cert1["cert_pem"]);
    assert_eq!(cert2["key_pem"], cert1["key_pem"]);
    assert_eq!(cert2["ip"], "192.168.10.42");
    assert_eq!(issuer.count(), 1);
    assert_eq!(
        dns.get_address(&hostname).await.unwrap().to_string(),
        "192.168.10.42"
    );

    // Upgrading to wildcard issues a wildcard cert + creates *.hostname DNS record
    let r = client
        .get(format!("{base}/v1/cert?wildcard=true"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let cert3: Value = r.json().await.unwrap();
    assert_eq!(cert3["wildcard"], true);
    assert_eq!(issuer.count(), 2);
    assert_eq!(
        dns.get_address(&format!("*.{hostname}"))
            .await
            .unwrap()
            .to_string(),
        "192.168.10.42"
    );
}

#[tokio::test]
async fn async_202_coalesces_slow_issuance() {
    let (base, _dir, _store, _dns, issuer) =
        spawn_test_server(None, Duration::from_millis(80), Duration::from_millis(300)).await;
    let client = Client::new();

    let reg: Value = client
        .post(format!("{base}/register/10.0.0.5"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let token = reg["password"].as_str().unwrap();

    // First call times out at 80ms -> returns 202 Accepted
    let r = client
        .get(format!("{base}/v1/cert"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::ACCEPTED);
    assert_eq!(r.headers().get("retry-after").unwrap(), "10");

    // Second call immediately waits for same in-flight task instead of spawning duplicate
    let r2 = client
        .get(format!("{base}/v1/cert"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    // Either 202 (if still within 80ms) or 200 after background completes
    if r2.status() == StatusCode::ACCEPTED {
        tokio::time::sleep(Duration::from_millis(350)).await;
        let r3 = client
            .get(format!("{base}/v1/cert"))
            .bearer_auth(token)
            .send()
            .await
            .unwrap();
        assert_eq!(r3.status(), StatusCode::OK);
    } else {
        assert_eq!(r2.status(), StatusCode::OK);
    }
    assert_eq!(issuer.count(), 1);
}

#[tokio::test]
async fn mode_b_acme_dns_rolling_txt_and_reaper() {
    let (base, _dir, store, dns, _issuer) =
        spawn_test_server(None, Duration::from_secs(5), Duration::ZERO).await;
    let client = Client::new();

    let reg1: Value = client
        .post(format!("{base}/register/172.16.0.10"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let reg2: Value = client
        .post(format!("{base}/register/172.16.0.11"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let u1 = reg1["username"].as_str().unwrap();
    let p1 = reg1["password"].as_str().unwrap();
    let sub1 = reg1["subdomain"].as_str().unwrap();
    let chal1 = reg1["fulldomain"].as_str().unwrap();

    // Invalid TXT rejected
    let bad = client
        .post(format!("{base}/update"))
        .header("X-Api-User", u1)
        .header("X-Api-Key", p1)
        .json(&json!({ "subdomain": sub1, "txt": "v=spf1 ~all" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);

    // Push 3 valid TXT records -> rolling buffer retains last 2
    let t1 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let t2 = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
    let t3 = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC";
    for t in [t1, t2, t3] {
        let ok = client
            .post(format!("{base}/update"))
            .header("X-Api-User", u1)
            .header("X-Api-Key", p1)
            .json(&json!({ "subdomain": sub1, "txt": t }))
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
    }
    assert_eq!(dns.get_txt_values(chal1).await, vec![t2, t3]);

    // Update IP via PUT /v1/ip
    let upd = client
        .put(format!("{base}/v1/ip"))
        .header("X-Api-User", u1)
        .header("X-Api-Key", p1)
        .json(&json!({ "ip": "172.16.0.99" }))
        .send()
        .await
        .unwrap();
    assert_eq!(upd.status(), StatusCode::OK);
    assert_eq!(
        dns.get_address(reg1["hostname"].as_str().unwrap())
            .await
            .unwrap()
            .to_string(),
        "172.16.0.99"
    );

    // Backdate reg1 by 731 days, keep reg2 fresh
    let old_ts = now_unix() - 731 * 86_400;
    store
        .update_account(u1, |rec| {
            rec.last_used_at = old_ts;
            Ok(())
        })
        .unwrap();

    let deleted = run_reaper_once(&store, dns.as_ref(), 730).await;
    assert_eq!(deleted, 1);
    assert!(store.get_by_username(u1).unwrap().is_none());
    assert!(
        store
            .get_by_username(reg2["username"].as_str().unwrap())
            .unwrap()
            .is_some()
    );
    assert!(
        dns.get_address(reg1["hostname"].as_str().unwrap())
            .await
            .is_none()
    );
    assert!(dns.get_txt_values(chal1).await.is_empty());
    assert!(
        dns.get_address(reg2["hostname"].as_str().unwrap())
            .await
            .is_some()
    );
}

#[tokio::test]
async fn delete_own_and_admin_accounts() {
    let (base, _dir, store, dns, _issuer) =
        spawn_test_server(Some("adm"), Duration::from_secs(5), Duration::ZERO).await;
    let client = Client::new();

    let reg1: Value = client
        .post(format!("{base}/register/192.168.100.10"))
        .bearer_auth("adm")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let reg2: Value = client
        .post(format!("{base}/register/192.168.100.11"))
        .bearer_auth("adm")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let h1 = reg1["hostname"].as_str().unwrap();
    let tok1 = reg1["password"].as_str().unwrap();
    let h2 = reg2["hostname"].as_str().unwrap();
    let tok2 = reg2["password"].as_str().unwrap();

    // Device deletes its own account via DELETE /v1/account
    let del1 = client
        .delete(format!("{base}/v1/account"))
        .bearer_auth(tok1)
        .send()
        .await
        .unwrap();
    assert_eq!(del1.status(), StatusCode::OK);
    assert!(dns.get_address(h1).await.is_none());
    assert!(
        store
            .get_by_username(reg1["username"].as_str().unwrap())
            .unwrap()
            .is_none()
    );

    // Subsequent GET /v1/cert with deleted token returns 401
    let cert_after = client
        .get(format!("{base}/v1/cert"))
        .bearer_auth(tok1)
        .send()
        .await
        .unwrap();
    assert_eq!(cert_after.status(), StatusCode::UNAUTHORIZED);

    // Admin deletes second account by hostname via DELETE /v1/account/{id}
    let unauth = client
        .delete(format!("{base}/v1/account/{h2}"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let del2 = client
        .delete(format!("{base}/v1/account/{h2}"))
        .bearer_auth("adm")
        .send()
        .await
        .unwrap();
    assert_eq!(del2.status(), StatusCode::OK);
    assert!(dns.get_address(h2).await.is_none());

    let cert_after2 = client
        .get(format!("{base}/v1/cert"))
        .bearer_auth(tok2)
        .send()
        .await
        .unwrap();
    assert_eq!(cert_after2.status(), StatusCode::UNAUTHORIZED);
}

async fn register_json(
    client: &Client,
    base: &str,
    admin: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    let mut req = client.post(format!("{base}/register")).json(&body);
    if let Some(tok) = admin {
        req = req.bearer_auth(tok);
    }
    let r = req.send().await.unwrap();
    let status = r.status();
    (status, r.json().await.unwrap_or(Value::Null))
}

#[tokio::test]
async fn named_host_on_extra_domain_full_lifecycle() {
    let (base, _dir, store, dns, _issuer) = spawn_test_server_with_domains(
        Some("adm"),
        Duration::from_secs(5),
        Duration::ZERO,
        &["lan.hexe.monster"],
    )
    .await;
    let client = Client::new();

    let (status, reg) = register_json(
        &client,
        &base,
        Some("adm"),
        json!({ "ip": "10.0.120.30", "name": "MQTT", "domain": "LAN.hexe.monster.", "wildcard": true }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reg}");
    assert_eq!(reg["hostname"], "mqtt.lan.hexe.monster");
    assert_eq!(reg["subdomain"], "mqtt");
    assert_eq!(reg["fulldomain"], "_acme-challenge.mqtt.lan.hexe.monster");
    assert_eq!(reg["wildcard"], true);
    assert_eq!(
        dns.get_address("mqtt.lan.hexe.monster")
            .await
            .unwrap()
            .to_string(),
        "10.0.120.30"
    );
    assert!(dns.get_address("*.mqtt.lan.hexe.monster").await.is_some());
    assert!(dns.get_address("mqtt.iot.hexe.monster").await.is_none());

    let username = reg["username"].as_str().unwrap();
    let token = reg["password"].as_str().unwrap();
    let rec = store.get_by_username(username).unwrap().unwrap();
    assert_eq!(rec.base_domain.as_deref(), Some("lan.hexe.monster"));

    // Certificate is issued for the named host (+ wildcard)
    let r = client
        .get(format!("{base}/v1/cert"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let cert: Value = r.json().await.unwrap();
    assert_eq!(cert["hostname"], "mqtt.lan.hexe.monster");
    let (_, pem) =
        x509_parser::pem::parse_x509_pem(cert["cert_pem"].as_str().unwrap().as_bytes()).unwrap();
    let (_, parsed) = x509_parser::parse_x509_certificate(&pem.contents).unwrap();
    let sans: Vec<String> = parsed
        .subject_alternative_name()
        .unwrap()
        .unwrap()
        .value
        .general_names
        .iter()
        .map(|n| n.to_string())
        .collect();
    assert!(
        sans.iter().any(|n| n.contains("mqtt.lan.hexe.monster")),
        "{sans:?}"
    );
    assert!(
        sans.iter().any(|n| n.contains("*.mqtt.lan.hexe.monster")),
        "{sans:?}"
    );

    // PUT /v1/ip moves the named host
    let upd = client
        .put(format!("{base}/v1/ip"))
        .bearer_auth(token)
        .json(&json!({ "ip": "10.0.120.31" }))
        .send()
        .await
        .unwrap();
    assert_eq!(upd.status(), StatusCode::OK);
    assert_eq!(
        upd.json::<Value>().await.unwrap()["hostname"],
        "mqtt.lan.hexe.monster"
    );
    assert_eq!(
        dns.get_address("mqtt.lan.hexe.monster")
            .await
            .unwrap()
            .to_string(),
        "10.0.120.31"
    );

    // acme-dns compatible /update writes the TXT under the named host
    let t = "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD";
    let ok = client
        .post(format!("{base}/update"))
        .header("X-Api-User", username)
        .header("X-Api-Key", token)
        .json(&json!({ "subdomain": "mqtt", "txt": t }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
    assert_eq!(
        dns.get_txt_values("_acme-challenge.mqtt.lan.hexe.monster")
            .await,
        vec![t]
    );

    // Admin delete by full hostname removes DNS records and the account
    let del = client
        .delete(format!("{base}/v1/account/mqtt.lan.hexe.monster"))
        .bearer_auth("adm")
        .send()
        .await
        .unwrap();
    assert_eq!(del.status(), StatusCode::OK);
    assert_eq!(
        del.json::<Value>().await.unwrap()["hostname"],
        "mqtt.lan.hexe.monster"
    );
    assert!(dns.get_address("mqtt.lan.hexe.monster").await.is_none());
    assert!(dns.get_address("*.mqtt.lan.hexe.monster").await.is_none());
    assert!(
        dns.get_txt_values("_acme-challenge.mqtt.lan.hexe.monster")
            .await
            .is_empty()
    );
    assert!(store.get_by_username(username).unwrap().is_none());
    store.ensure_consistent().unwrap();
}

#[tokio::test]
async fn named_hosts_uniqueness_per_domain_and_admin_delete_targeting() {
    let (base, _dir, store, dns, _issuer) = spawn_test_server_with_domains(
        Some("adm"),
        Duration::from_secs(5),
        Duration::ZERO,
        &["lan.hexe.monster"],
    )
    .await;
    let client = Client::new();

    // Name on the default BASE_DOMAIN (no `domain` given)
    let (s1, r1) = register_json(
        &client,
        &base,
        Some("adm"),
        json!({ "ip": "192.168.1.10", "name": "mqtt" }),
    )
    .await;
    assert_eq!(s1, StatusCode::CREATED);
    assert_eq!(r1["hostname"], "mqtt.iot.hexe.monster");
    let rec1 = store
        .get_by_username(r1["username"].as_str().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(rec1.base_domain, None);

    // Same label under the extra domain is a different host -> allowed
    let (s2, r2) = register_json(
        &client,
        &base,
        Some("adm"),
        json!({ "ip": "192.168.1.11", "name": "mqtt", "domain": "lan.hexe.monster" }),
    )
    .await;
    assert_eq!(s2, StatusCode::CREATED);
    assert_eq!(r2["hostname"], "mqtt.lan.hexe.monster");

    // Duplicates (also case-insensitive / explicit default domain) -> 409, DNS untouched
    for body in [
        json!({ "ip": "192.168.1.99", "name": "mqtt" }),
        json!({ "ip": "192.168.1.99", "name": "MQTT", "domain": "iot.hexe.monster" }),
        json!({ "ip": "192.168.1.99", "name": "mqtt", "domain": "lan.hexe.monster" }),
    ] {
        let (s, v) = register_json(&client, &base, Some("adm"), body).await;
        assert_eq!(s, StatusCode::CONFLICT, "{v}");
        assert!(v["error"].as_str().unwrap().contains("already exists"));
    }
    assert_eq!(
        dns.get_address("mqtt.iot.hexe.monster")
            .await
            .unwrap()
            .to_string(),
        "192.168.1.10"
    );
    assert_eq!(
        dns.get_address("mqtt.lan.hexe.monster")
            .await
            .unwrap()
            .to_string(),
        "192.168.1.11"
    );

    // Random slug under the extra domain
    let (s3, r3) = register_json(
        &client,
        &base,
        Some("adm"),
        json!({ "ip": "192.168.1.12", "domain": "lan.hexe.monster" }),
    )
    .await;
    assert_eq!(s3, StatusCode::CREATED);
    assert!(
        r3["hostname"]
            .as_str()
            .unwrap()
            .ends_with(".lan.hexe.monster")
    );
    assert_ne!(r3["subdomain"], "mqtt");

    // Path-style registration with query params
    let r = client
        .post(format!(
            "{base}/register/192.168.1.13?name=homeassistant&domain=lan.hexe.monster"
        ))
        .bearer_auth("adm")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    assert_eq!(
        r.json::<Value>().await.unwrap()["hostname"],
        "homeassistant.lan.hexe.monster"
    );

    // Admin delete by bare label only addresses the default BASE_DOMAIN host
    let del = client
        .delete(format!("{base}/v1/account/mqtt"))
        .bearer_auth("adm")
        .send()
        .await
        .unwrap();
    assert_eq!(del.status(), StatusCode::OK);
    assert_eq!(
        del.json::<Value>().await.unwrap()["hostname"],
        "mqtt.iot.hexe.monster"
    );
    assert!(dns.get_address("mqtt.iot.hexe.monster").await.is_none());
    assert!(dns.get_address("mqtt.lan.hexe.monster").await.is_some());

    // Name is free again on the default domain after deletion
    let (s4, _) = register_json(
        &client,
        &base,
        Some("adm"),
        json!({ "ip": "192.168.1.14", "name": "mqtt" }),
    )
    .await;
    assert_eq!(s4, StatusCode::CREATED);

    // Reaper cleans up named extra-domain hosts via their own domain
    let u2 = r2["username"].as_str().unwrap();
    store
        .update_account(u2, |rec| {
            rec.last_used_at = now_unix() - 731 * 86_400;
            Ok(())
        })
        .unwrap();
    assert_eq!(run_reaper_once(&store, dns.as_ref(), 730).await, 1);
    assert!(dns.get_address("mqtt.lan.hexe.monster").await.is_none());
    assert!(store.get_by_username(u2).unwrap().is_none());
    store.ensure_consistent().unwrap();
}

#[tokio::test]
async fn named_registration_rejections() {
    let (base, _dir, store, _dns, _issuer) = spawn_test_server_with_domains(
        Some("adm"),
        Duration::from_secs(5),
        Duration::ZERO,
        &["lan.hexe.monster"],
    )
    .await;
    let client = Client::new();

    // Choosing a name does not bypass the ADMIN_TOKEN gate on registration
    let (s, _) = register_json(
        &client,
        &base,
        None,
        json!({ "ip": "192.168.1.10", "name": "mqtt" }),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = register_json(
        &client,
        &base,
        Some("wrong"),
        json!({ "ip": "192.168.1.10", "name": "mqtt" }),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // Invalid labels -> 400
    for name in ["-mqtt", "mqtt-", "mq.tt", "mq_tt", "*", "", &"a".repeat(64)] {
        let (s, v) = register_json(
            &client,
            &base,
            Some("adm"),
            json!({ "ip": "192.168.1.10", "name": name }),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "name {name:?}: {v}");
    }

    // Unknown / unconfigured / parent domains -> 400
    for domain in [
        "wan.hexe.monster",
        "hexe.monster",
        "x.lan.hexe.monster",
        "evil.com",
    ] {
        let (s, v) = register_json(
            &client,
            &base,
            Some("adm"),
            json!({ "ip": "192.168.1.10", "name": "mqtt", "domain": domain }),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "domain {domain}: {v}");
        assert!(v["error"].as_str().unwrap().contains("unknown domain"));
    }
    assert_eq!(store.count_accounts().unwrap(), 0);
}

#[tokio::test]
async fn extra_domain_rejected_when_not_configured_but_names_work_without_admin_token() {
    // No EXTRA_BASE_DOMAINS, no ADMIN_TOKEN (registration open, e.g. behind Cloudflare Access)
    let (base, _dir, _store, _dns, _issuer) =
        spawn_test_server(None, Duration::from_secs(5), Duration::ZERO).await;
    let client = Client::new();

    let (s, v) = register_json(
        &client,
        &base,
        None,
        json!({ "ip": "192.168.1.10", "name": "mqtt", "domain": "lan.hexe.monster" }),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");

    let (s, v) = register_json(
        &client,
        &base,
        None,
        json!({ "ip": "192.168.1.10", "name": "mqtt" }),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["hostname"], "mqtt.iot.hexe.monster");
}
