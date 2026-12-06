use std::sync::Arc;
use std::time::Duration;

use tracing::{error, info, warn};

use crate::db::{AccountStore, now_unix};
use crate::dns::DnsProvider;

pub async fn run_reaper_once(
    store: &AccountStore,
    dns: &dyn DnsProvider,
    ttl_days: u64,
) -> usize {
    let ttl_secs = ttl_days.saturating_mul(86_400);
    let now = now_unix();
    let expired = match store.list_expired(now, ttl_secs) {
        Ok(list) => list,
        Err(err) => {
            error!(%err, "failed listing expired accounts");
            return 0;
        }
    };

    let mut deleted = 0usize;
    for rec in expired {
        if let Err(err) = dns
            .delete_subdomain_records(
                &rec.subdomain,
                rec.host_record_id.as_deref(),
                rec.wildcard_record_id.as_deref(),
                &rec.txt_records,
            )
            .await
        {
            warn!(
                %err,
                username = %rec.username,
                subdomain = %rec.subdomain,
                "DNS cleanup failed for expired account; keeping DB record to retry later"
            );
            continue;
        }

        match store.delete_account(&rec.username) {
            Ok(true) => {
                deleted += 1;
                info!(
                    username = %rec.username,
                    subdomain = %rec.subdomain,
                    "expired inactive account deleted"
                );
            }
            Ok(false) => {}
            Err(err) => {
                error!(%err, username = %rec.username, "failed deleting expired account from db");
            }
        }
    }
    deleted
}

pub fn spawn_reaper_task(
    store: Arc<AccountStore>,
    dns: Arc<dyn DnsProvider>,
    ttl_days: u64,
) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(24 * 3600));
        loop {
            interval.tick().await;
            let count = run_reaper_once(&store, dns.as_ref(), ttl_days).await;
            if count > 0 {
                info!(deleted = count, "inactivity reaper pass completed");
            }
        }
    });
}
