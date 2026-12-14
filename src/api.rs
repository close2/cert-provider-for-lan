use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware,
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::{Mutex, watch};
use tracing::{error, info, warn};
use uuid::Uuid;

use crate::acme::CertIssuer;
use crate::crypto::{
    constant_time_secret_eq, decrypt_private_key, encrypt_private_key, generate_secret_token,
    generate_subdomain_slug, hash_token,
};
use crate::db::{AccountRecord, AccountStore, CachedCert, DbError, now_unix, subdomain_index_key};
use crate::dns::{DnsProvider, challenge_fqdn_for, validate_acme_txt};
use crate::ip_validation::validate_lan_ip;
use crate::rate_limit::{RateLimiter, rate_limit_middleware};

type InFlightRx = watch::Receiver<Option<Result<(), String>>>;

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<AccountStore>,
    pub dns: Arc<dyn DnsProvider>,
    pub issuer: Arc<dyn CertIssuer>,
    pub admin_token: Option<String>,
    pub default_wildcard: bool,
    pub renew_before_days: u64,
    pub max_accounts: usize,
    pub allow_cgnat: bool,
    pub sync_cert_wait: Duration,
    in_flight: Arc<Mutex<HashMap<String, InFlightRx>>>,
    register_lock: Arc<Mutex<()>>,
}

impl AppState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        store: Arc<AccountStore>,
        dns: Arc<dyn DnsProvider>,
        issuer: Arc<dyn CertIssuer>,
        admin_token: Option<String>,
        default_wildcard: bool,
        renew_before_days: u64,
        max_accounts: usize,
        allow_cgnat: bool,
        sync_cert_wait: Duration,
    ) -> Self {
        Self {
            store,
            dns,
            issuer,
            admin_token,
            default_wildcard,
            renew_before_days,
            max_accounts,
            allow_cgnat,
            sync_cert_wait,
            in_flight: Arc::new(Mutex::new(HashMap::new())),
            register_lock: Arc::new(Mutex::new(())),
        }
    }
}

pub fn build_router(state: AppState, rate_limit_per_min: u32) -> Router {
    let limiter = RateLimiter::new(rate_limit_per_min);
    Router::new()
        .route("/healthz", get(healthz))
        .route("/register", post(register_body))
        .route("/register/{ip}", post(register_path))
        .route("/v1/cert", get(get_cert))
        .route("/v1/ip", put(update_ip).post(update_ip))
        .route("/v1/account", delete(delete_own_account))
        .route("/v1/account/{id}", delete(delete_account_admin))
        .route("/update", post(acme_dns_update))
        .layer(middleware::from_fn_with_state(
            limiter,
            rate_limit_middleware,
        ))
        .layer(DefaultBodyLimit::max(4096))
        .with_state(state)
}

#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, msg: impl Into<String>) -> Self {
        Self {
            status,
            message: msg.into(),
        }
    }

    fn unauthorized(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, msg)
    }

    fn bad_request(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, msg)
    }

    fn forbidden(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, msg)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(err: anyhow::Error) -> Self {
        if let Some(db_err) = err.downcast_ref::<DbError>() {
            return match db_err {
                DbError::MaxAccountsReached(_) => {
                    Self::new(StatusCode::SERVICE_UNAVAILABLE, db_err.to_string())
                }
                DbError::SubdomainConflict => Self::new(StatusCode::CONFLICT, db_err.to_string()),
                DbError::NotFound => Self::new(StatusCode::NOT_FOUND, db_err.to_string()),
            };
        }
        error!(err = %format!("{err:#}"), "internal server error");
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
    }
}

async fn healthz(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    state.store.check_ready()?;
    Ok((StatusCode::OK, Json(json!({ "status": "ok" }))))
}

#[derive(Deserialize, Default)]
struct RegisterQuery {
    wildcard: Option<bool>,
    name: Option<String>,
    domain: Option<String>,
}

#[derive(Deserialize)]
struct RegisterBody {
    ip: IpAddr,
    wildcard: Option<bool>,
    /// Optional fixed hostname label (`<name>.<domain>`); random slug when absent.
    name: Option<String>,
    /// Optional base domain; must be `BASE_DOMAIN` or one of `EXTRA_BASE_DOMAINS`.
    domain: Option<String>,
}

#[derive(Serialize)]
struct RegisterResponse {
    hostname: String,
    username: String,
    password: String,
    subdomain: String,
    fulldomain: String,
    wildcard: bool,
}

fn check_admin_auth(headers: &HeaderMap, configured: Option<&str>) -> Result<(), ApiError> {
    let Some(expected) = configured else {
        return Ok(());
    };
    let Some(provided) = extract_bearer(headers) else {
        return Err(ApiError::unauthorized("missing admin bearer token"));
    };
    if !constant_time_secret_eq(provided, expected) {
        return Err(ApiError::unauthorized("invalid admin token"));
    }
    Ok(())
}

fn extract_bearer(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let rest = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))?;
    let trimmed = rest.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

fn extract_device_token(headers: &HeaderMap) -> Option<&str> {
    if let Some(bearer) = extract_bearer(headers) {
        return Some(bearer);
    }
    headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

async fn authenticate_device(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(AccountRecord, String), ApiError> {
    let token = extract_device_token(headers)
        .ok_or_else(|| ApiError::unauthorized("missing device token"))?;
    let user_hdr = headers
        .get("x-api-user")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let account = if let Some(username) = user_hdr {
        state.store.authenticate_user_key(username, token)?
    } else {
        state.store.authenticate_bearer(token)?
    }
    .ok_or_else(|| ApiError::unauthorized("invalid device credentials"))?;

    Ok((account, token.to_string()))
}

async fn register_path(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(ip_str): Path<String>,
    Query(query): Query<RegisterQuery>,
) -> Result<impl IntoResponse, ApiError> {
    check_admin_auth(&headers, state.admin_token.as_deref())?;
    let ip: IpAddr = ip_str
        .parse()
        .map_err(|_| ApiError::bad_request("invalid IP address"))?;
    let wildcard = query.wildcard.unwrap_or(state.default_wildcard);
    perform_register(state, ip, wildcard, query.name, query.domain).await
}

async fn register_body(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<RegisterQuery>,
    Json(body): Json<RegisterBody>,
) -> Result<impl IntoResponse, ApiError> {
    check_admin_auth(&headers, state.admin_token.as_deref())?;
    let wildcard = body
        .wildcard
        .or(query.wildcard)
        .unwrap_or(state.default_wildcard);
    let name = body.name.or(query.name);
    let domain = body.domain.or(query.domain);
    perform_register(state, body.ip, wildcard, name, domain).await
}

/// Validates a user-chosen hostname label: a single lowercase DNS label
/// matching `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$` (input is lowercased first).
pub fn normalize_host_label(raw: &str) -> Result<String, String> {
    let label = raw.trim().to_ascii_lowercase();
    let bytes = label.as_bytes();
    let valid = !bytes.is_empty()
        && bytes.len() <= 63
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        && bytes[0] != b'-'
        && bytes[bytes.len() - 1] != b'-';
    if valid {
        Ok(label)
    } else {
        Err(format!(
            "invalid name '{raw}': must be a single DNS label of 1-63 characters [a-z0-9-], not starting or ending with '-'"
        ))
    }
}

/// Resolves the requested base domain. Returns `None` for the default `BASE_DOMAIN`
/// (stored as `None` for backwards compatibility) or `Some(extra_domain)`.
fn resolve_register_domain(
    state: &AppState,
    requested: Option<&str>,
) -> Result<Option<String>, ApiError> {
    let Some(raw) = requested.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let wanted = raw.trim_end_matches('.').to_ascii_lowercase();
    let domains = state.dns.base_domains();
    if wanted == state.dns.base_domain() {
        return Ok(None);
    }
    if domains.iter().skip(1).any(|d| *d == wanted) {
        return Ok(Some(wanted));
    }
    Err(ApiError::bad_request(format!(
        "unknown domain '{raw}'; configured base domains: {}",
        domains.join(", ")
    )))
}

async fn perform_register(
    state: AppState,
    ip: IpAddr,
    wildcard: bool,
    name: Option<String>,
    domain: Option<String>,
) -> Result<(StatusCode, Json<RegisterResponse>), ApiError> {
    validate_lan_ip(ip, state.allow_cgnat).map_err(|e| ApiError::bad_request(e.to_string()))?;
    let base_domain = resolve_register_domain(&state, domain.as_deref())?;
    let chosen_name = name
        .as_deref()
        .map(normalize_host_label)
        .transpose()
        .map_err(ApiError::bad_request)?;

    // Serialize registrations so the "name free?" check, DNS creation and DB insert
    // are atomic: a losing concurrent request must never touch the winner's DNS records.
    let _register_guard = state.register_lock.lock().await;

    if state.store.count_accounts()? >= state.max_accounts {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            format!("maximum account limit ({}) reached", state.max_accounts),
        ));
    }

    let subdomain = match chosen_name {
        Some(label) => {
            if state
                .store
                .subdomain_exists(&subdomain_index_key(&label, base_domain.as_deref()))?
            {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    format!(
                        "hostname '{label}.{}' already exists",
                        base_domain.as_deref().unwrap_or(state.dns.base_domain())
                    ),
                ));
            }
            label
        }
        None => {
            let mut subdomain = None;
            for _ in 0..16 {
                let candidate = generate_subdomain_slug();
                if !state
                    .store
                    .subdomain_exists(&subdomain_index_key(&candidate, base_domain.as_deref()))?
                {
                    subdomain = Some(candidate);
                    break;
                }
            }
            subdomain
                .ok_or_else(|| ApiError::new(StatusCode::CONFLICT, "failed allocating subdomain"))?
        }
    };
    let hostname = format!(
        "{subdomain}.{}",
        base_domain.as_deref().unwrap_or(state.dns.base_domain())
    );

    let mut host_record_id = None;
    let mut wildcard_record_id = None;
    if let Err(err) = state
        .dns
        .sync_ip(
            &hostname,
            ip,
            wildcard,
            &mut host_record_id,
            &mut wildcard_record_id,
        )
        .await
    {
        error!(err = %format!("{err:#}"), %hostname, "Cloudflare DNS sync failed during registration");
        return Err(ApiError::new(
            StatusCode::BAD_GATEWAY,
            "failed creating DNS records",
        ));
    }

    let username = Uuid::new_v4().to_string();
    let password = generate_secret_token();
    let now = now_unix();

    let record = AccountRecord {
        username: username.clone(),
        subdomain: subdomain.clone(),
        token_hash: hash_token(&password),
        ip,
        wildcard,
        host_record_id,
        wildcard_record_id,
        txt_records: Vec::new(),
        cached_cert: None,
        created_at: now,
        last_used_at: now,
        base_domain,
    };

    if let Err(err) = state.store.create_account(&record, state.max_accounts) {
        let _ = state
            .dns
            .delete_host_records(
                &hostname,
                record.host_record_id.as_deref(),
                record.wildcard_record_id.as_deref(),
                &[],
            )
            .await;
        return Err(err.into());
    }

    let fulldomain = challenge_fqdn_for(&hostname);
    info!(%username, %hostname, %ip, wildcard, "registered new device");

    Ok((
        StatusCode::CREATED,
        Json(RegisterResponse {
            hostname,
            username,
            password,
            subdomain,
            fulldomain,
            wildcard,
        }),
    ))
}

#[derive(Deserialize, Default)]
struct CertQuery {
    ip: Option<IpAddr>,
    wildcard: Option<bool>,
    force_renew: Option<bool>,
}

#[derive(Serialize)]
struct CertResponse {
    hostname: String,
    cert_pem: String,
    key_pem: String,
    expires_at: u64,
    wildcard: bool,
    ip: IpAddr,
}

async fn get_cert(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<CertQuery>,
) -> Result<Response, ApiError> {
    let (mut account, token) = authenticate_device(&state, &headers).await?;
    let now = now_unix();

    if let Some(new_ip) = query.ip {
        validate_lan_ip(new_ip, state.allow_cgnat)
            .map_err(|e| ApiError::bad_request(e.to_string()))?;
    }

    let desired_wildcard = query.wildcard.unwrap_or(account.wildcard);
    let needs_dns_sync =
        query.ip.is_some_and(|ip| ip != account.ip) || (desired_wildcard && !account.wildcard);

    if needs_dns_sync {
        let target_ip = query.ip.unwrap_or(account.ip);
        let mut host_id = account.host_record_id.clone();
        let mut wild_id = account.wildcard_record_id.clone();
        if let Err(err) = state
            .dns
            .sync_ip(
                &account.hostname(state.dns.base_domain()),
                target_ip,
                desired_wildcard,
                &mut host_id,
                &mut wild_id,
            )
            .await
        {
            error!(err = %format!("{err:#}"), username = %account.username, "failed syncing IP on /v1/cert");
            return Err(ApiError::new(
                StatusCode::BAD_GATEWAY,
                "failed updating DNS IP record",
            ));
        }

        account = state.store.update_account(&account.username, |rec| {
            rec.ip = target_ip;
            rec.wildcard = desired_wildcard;
            rec.host_record_id = host_id;
            rec.wildcard_record_id = wild_id;
            rec.last_used_at = now;
            Ok(())
        })?;
    } else {
        state.store.touch_last_used(&account.username, now)?;
    }

    let force_renew = query.force_renew.unwrap_or(false);
    let renew_threshold = now.saturating_add(state.renew_before_days.saturating_mul(86_400));

    if !force_renew
        && let Some(cached) = account.cached_cert.as_ref()
        && cached.expires_at > renew_threshold
        && (!desired_wildcard || cached.cert_wildcard)
    {
        let key_pem = decrypt_private_key(&token, &account.subdomain, &cached.encrypted_key)
            .map_err(|_| {
                ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "failed decrypting key")
            })?;
        let resp = CertResponse {
            hostname: account.hostname(state.dns.base_domain()),
            cert_pem: cached.cert_pem.clone(),
            key_pem,
            expires_at: cached.expires_at,
            wildcard: cached.cert_wildcard,
            ip: account.ip,
        };
        return Ok((StatusCode::OK, Json(resp)).into_response());
    }

    let mut rx = ensure_issuance_task(&state, &account, &token, desired_wildcard).await;

    let wait_res = tokio::time::timeout(state.sync_cert_wait, rx.wait_for(|v| v.is_some())).await;

    match wait_res {
        Ok(Ok(guard)) => match guard.as_ref().expect("wait_for ensured Some") {
            Ok(()) => {
                let fresh = state
                    .store
                    .get_by_username(&account.username)?
                    .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "account vanished"))?;
                let hostname = fresh.hostname(state.dns.base_domain());
                let cached = fresh.cached_cert.ok_or_else(|| {
                    ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "missing issued cert")
                })?;
                let key_pem = decrypt_private_key(&token, &fresh.subdomain, &cached.encrypted_key)
                    .map_err(|_| {
                        ApiError::new(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "failed decrypting issued key",
                        )
                    })?;
                let resp = CertResponse {
                    hostname,
                    cert_pem: cached.cert_pem,
                    key_pem,
                    expires_at: cached.expires_at,
                    wildcard: cached.cert_wildcard,
                    ip: fresh.ip,
                };
                Ok((StatusCode::OK, Json(resp)).into_response())
            }
            Err(err_msg) => {
                warn!(username = %account.username, %err_msg, "certificate issuance failed");
                Err(ApiError::new(
                    StatusCode::BAD_GATEWAY,
                    format!("certificate issuance failed: {err_msg}"),
                ))
            }
        },
        Ok(Err(_closed)) => Err(ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "issuance worker terminated unexpectedly",
        )),
        Err(_elapsed) => {
            let mut resp = (
                StatusCode::ACCEPTED,
                Json(json!({
                    "status": "pending",
                    "retry_after": 10
                })),
            )
                .into_response();
            resp.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("10"));
            Ok(resp)
        }
    }
}

async fn ensure_issuance_task(
    state: &AppState,
    account: &AccountRecord,
    token: &str,
    desired_wildcard: bool,
) -> InFlightRx {
    let mut map = state.in_flight.lock().await;
    if let Some(existing_rx) = map.get(&account.username) {
        return existing_rx.clone();
    }

    let (tx, rx) = watch::channel(None);
    map.insert(account.username.clone(), rx.clone());
    drop(map);

    let state_clone = state.clone();
    let username = account.username.clone();
    let subdomain = account.subdomain.clone();
    let hostname = account.hostname(state.dns.base_domain());
    let mut txt_ring = account.txt_records.clone();
    let token_owned = token.to_string();

    tokio::spawn(async move {
        let outcome = match state_clone
            .issuer
            .issue_cert(
                &hostname,
                desired_wildcard,
                state_clone.dns.as_ref(),
                &mut txt_ring,
            )
            .await
        {
            Ok(issued) => match encrypt_private_key(&token_owned, &subdomain, &issued.key_pem) {
                Ok(encrypted_key) => {
                    let cached = CachedCert {
                        cert_pem: issued.cert_pem,
                        encrypted_key,
                        expires_at: issued.expires_at,
                        cert_wildcard: issued.wildcard,
                    };
                    let now = now_unix();
                    match state_clone.store.update_account(&username, |rec| {
                        rec.wildcard = desired_wildcard;
                        rec.txt_records = txt_ring;
                        rec.cached_cert = Some(cached);
                        rec.last_used_at = now;
                        Ok(())
                    }) {
                        Ok(_) => Ok(()),
                        Err(e) => Err(format!("{e:#}")),
                    }
                }
                Err(e) => Err(format!("{e:#}")),
            },
            Err(e) => {
                let err_chain = format!("{e:#}");
                warn!(
                    username = %username,
                    subdomain = %subdomain,
                    err = %err_chain,
                    "background certificate issuance failed"
                );
                let _ = state_clone.store.update_account(&username, |rec| {
                    rec.txt_records = txt_ring;
                    Ok(())
                });
                Err(err_chain)
            }
        };

        let mut map = state_clone.in_flight.lock().await;
        map.remove(&username);
        drop(map);
        let _ = tx.send(Some(outcome));
    });

    rx
}

#[derive(Deserialize)]
struct UpdateIpBody {
    ip: IpAddr,
    wildcard: Option<bool>,
}

async fn update_ip(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<UpdateIpBody>,
) -> Result<impl IntoResponse, ApiError> {
    let (account, _) = authenticate_device(&state, &headers).await?;
    validate_lan_ip(body.ip, state.allow_cgnat)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;

    let wildcard = body.wildcard.unwrap_or(account.wildcard);
    let mut host_id = account.host_record_id.clone();
    let mut wild_id = account.wildcard_record_id.clone();

    if let Err(err) = state
        .dns
        .sync_ip(
            &account.hostname(state.dns.base_domain()),
            body.ip,
            wildcard,
            &mut host_id,
            &mut wild_id,
        )
        .await
    {
        error!(err = %format!("{err:#}"), username = %account.username, "DNS IP update failed");
        return Err(ApiError::new(
            StatusCode::BAD_GATEWAY,
            "failed updating DNS records",
        ));
    }

    let updated = state.store.update_account(&account.username, |rec| {
        rec.ip = body.ip;
        rec.wildcard = wildcard;
        rec.host_record_id = host_id;
        rec.wildcard_record_id = wild_id;
        rec.last_used_at = now_unix();
        Ok(())
    })?;

    Ok((
        StatusCode::OK,
        Json(json!({
            "hostname": updated.hostname(state.dns.base_domain()),
            "ip": updated.ip,
            "wildcard": updated.wildcard
        })),
    ))
}

#[derive(Deserialize)]
struct AcmeDnsUpdateBody {
    subdomain: Option<String>,
    txt: String,
}

async fn acme_dns_update(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<AcmeDnsUpdateBody>,
) -> Result<impl IntoResponse, ApiError> {
    let (account, _) = authenticate_device(&state, &headers).await?;

    if let Some(sub) = body.subdomain.as_deref()
        && sub != account.subdomain
    {
        return Err(ApiError::forbidden("subdomain does not match credentials"));
    }

    if !validate_acme_txt(&body.txt) {
        return Err(ApiError::bad_request(
            "txt must be a valid 43-char base64url ACME challenge digest",
        ));
    }

    let mut ring = account.txt_records.clone();
    if let Err(err) = state
        .dns
        .push_acme_txt(
            &account.hostname(state.dns.base_domain()),
            &body.txt,
            &mut ring,
        )
        .await
    {
        error!(err = %format!("{err:#}"), username = %account.username, "failed pushing ACME TXT record");
        return Err(ApiError::new(
            StatusCode::BAD_GATEWAY,
            "failed updating ACME TXT record",
        ));
    }

    state.store.update_account(&account.username, |rec| {
        rec.txt_records = ring;
        rec.last_used_at = now_unix();
        Ok(())
    })?;

    Ok((StatusCode::OK, Json(json!({ "txt": body.txt }))))
}

async fn delete_own_account(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let (account, _) = authenticate_device(&state, &headers).await?;
    delete_account_and_dns(&state, &account).await
}

async fn delete_account_admin(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    if state.admin_token.is_none() {
        return Err(ApiError::forbidden(
            "admin account deletion requires ADMIN_TOKEN",
        ));
    }
    check_admin_auth(&headers, state.admin_token.as_deref())?;

    // `id` may be a username, a bare subdomain (default BASE_DOMAIN) or a full
    // hostname under any configured base domain.
    let trimmed = id.trim().trim_end_matches('.').to_ascii_lowercase();
    let default_domain = state.dns.base_domain();
    let index_key = state
        .dns
        .base_domains()
        .iter()
        .find_map(|d| {
            let slug = trimmed.strip_suffix(&format!(".{d}"))?;
            let domain = (d != default_domain).then_some(d.as_str());
            Some(subdomain_index_key(slug, domain))
        })
        .unwrap_or_else(|| trimmed.clone());

    let account = state
        .store
        .get_by_username(&id)?
        .or(state.store.get_by_subdomain(&index_key)?)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "account not found"))?;

    delete_account_and_dns(&state, &account).await
}

async fn delete_account_and_dns(
    state: &AppState,
    account: &AccountRecord,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let hostname = account.hostname(state.dns.base_domain());
    if let Err(err) = state
        .dns
        .delete_host_records(
            &hostname,
            account.host_record_id.as_deref(),
            account.wildcard_record_id.as_deref(),
            &account.txt_records,
        )
        .await
    {
        error!(
            err = %format!("{err:#}"),
            username = %account.username,
            subdomain = %account.subdomain,
            "DNS cleanup failed during account deletion"
        );
        return Err(ApiError::new(
            StatusCode::BAD_GATEWAY,
            "failed deleting DNS records",
        ));
    }

    state.store.delete_account(&account.username)?;
    info!(username = %account.username, %hostname, "deleted account and DNS records");

    Ok((
        StatusCode::OK,
        Json(json!({
            "deleted": true,
            "username": account.username,
            "hostname": hostname
        })),
    ))
}

#[cfg(test)]
mod tests {
    use super::normalize_host_label;

    #[test]
    fn host_label_validation() {
        assert_eq!(normalize_host_label("mqtt").unwrap(), "mqtt");
        assert_eq!(
            normalize_host_label(" HomeAssistant ").unwrap(),
            "homeassistant"
        );
        assert_eq!(normalize_host_label("a").unwrap(), "a");
        assert_eq!(normalize_host_label("x-1-y").unwrap(), "x-1-y");
        assert!(normalize_host_label(&"a".repeat(63)).is_ok());

        for bad in [
            "",
            "-mqtt",
            "mqtt-",
            "mq.tt",
            "mq_tt",
            "*",
            "_acme-challenge",
            "mqtt.lan.hexe.monster",
            "m\u{fc}nchen",
        ] {
            assert!(
                normalize_host_label(bad).is_err(),
                "{bad:?} should be rejected"
            );
        }
        assert!(normalize_host_label(&"a".repeat(64)).is_err());
    }
}
