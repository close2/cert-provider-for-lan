use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::net::TcpListener;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

use cert_provider::acme::{CertIssuer, LetsEncryptIssuer, MockCertIssuer};
use cert_provider::api::{AppState, build_router};
use cert_provider::config::Config;
use cert_provider::db::AccountStore;
use cert_provider::dns::{CloudflareDns, DnsProvider, InMemoryDns};
use cert_provider::reaper::{run_reaper_once, spawn_reaper_task};

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("cert_provider=info,tower_http=info")),
        )
        .init();

    let cfg = Config::from_env()?;

    if cfg.admin_token.is_none() {
        warn!(
            "ADMIN_TOKEN is unset; /register endpoints are open (rely on Cloudflare Access if exposed)"
        );
    }
    if cfg.mock_dns {
        warn!("MOCK_DNS=true: DNS updates stay in memory and are NOT sent to Cloudflare");
    }
    if cfg.mock_acme {
        warn!("MOCK_ACME=true: issuing self-signed test certificates instead of ACMEv2");
    }

    let store = Arc::new(AccountStore::open(&cfg.data_dir.join("state.redb"))?);

    let dns: Arc<dyn DnsProvider> = if cfg.mock_dns {
        Arc::new(
            InMemoryDns::new(cfg.base_domain.clone())
                .with_extra_domains(cfg.extra_base_domains.clone()),
        )
    } else {
        Arc::new(
            CloudflareDns::new(
                cfg.cf_api_token.clone(),
                cfg.cf_zone_id.clone(),
                cfg.base_domain.clone(),
            )?
            .with_extra_domains(cfg.extra_base_domains.clone()),
        )
    };

    let issuer: Arc<dyn CertIssuer> = if cfg.mock_acme {
        Arc::new(MockCertIssuer::new(Duration::ZERO))
    } else {
        Arc::new(LetsEncryptIssuer::new(
            cfg.acme_directory_url.clone(),
            cfg.acme_contact_email.clone(),
            &cfg.data_dir,
            cfg.dns_propagation_wait_secs,
        )?)
    };

    let deleted_on_boot = run_reaper_once(&store, dns.as_ref(), cfg.account_ttl_days).await;
    if deleted_on_boot > 0 {
        info!(
            deleted = deleted_on_boot,
            "startup inactivity reaper removed expired accounts"
        );
    }
    spawn_reaper_task(store.clone(), dns.clone(), cfg.account_ttl_days);

    let state = AppState::new(
        store,
        dns,
        issuer,
        cfg.admin_token,
        cfg.default_wildcard,
        cfg.renew_before_days,
        cfg.max_accounts,
        cfg.allow_cgnat,
        Duration::from_secs(cfg.sync_cert_wait_secs),
    );

    let app = build_router(state, cfg.rate_limit_per_min);
    let listener = TcpListener::bind(cfg.listen_addr).await?;
    info!(
        listen = %cfg.listen_addr,
        base_domain = %cfg.base_domain,
        extra_base_domains = ?cfg.extra_base_domains,
        default_wildcard = cfg.default_wildcard,
        account_ttl_days = cfg.account_ttl_days,
        "cert-provider listening"
    );

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;

    Ok(())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    info!("shutdown signal received");
}
