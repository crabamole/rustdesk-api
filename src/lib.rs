// Copyright (c) 2024 Ronan LE MEILLAT for SCTG Development
//
// This file is part of the SCTGDesk project.
//
// SCTGDesk is free software: you can redistribute it and/or modify
// it under the terms of the Affero General Public License version 3 as
// published by the Free Software Foundation.
//
// SCTGDesk is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// Affero General Public License for more details.
//
// You should have received a copy of the Affero General Public License
// along with SCTGDesk. If not, see <https://www.gnu.org/licenses/agpl-3.0.html>.
mod api;
mod device_call;
mod extended_json;
pub mod admission_webhook;
pub mod audit_export;
pub mod cli;

use std::collections::HashMap;
use std::env;
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use api::ActionResponse;
use extended_json::ExtendedJson;
use rocket::fairing::{Fairing, Info, Kind};
use rocket::http::{ContentType, Header, Status};
use rocket::response::{Redirect, Responder};
use rocket::{async_trait, delete, options, put, routes, uri};
use rocket::{Request, Response};


use state::{self};

#[cfg(feature = "ui")]
use ui;
use utils::guid_into_uuid;
use utils::AbProfile;
use utils::AbRule;
use utils::AbRuleAddRequest;
use utils::AbRuleDeleteRequest;
use utils::AbRulesResponse;
use utils::AbSharedAddRequest;
use utils::AbSharedNameRequest;
use utils::AddGoupRequest;
use utils::UpdateGoupRequest;
use utils::{
    self, get_host::parse_public_url, AbPeer, AbPeersResponse, AbPersonal, AbSettingsResponse,
    AbSharedProfilesResponse, AbTag, BearerAuthToken, OidcAuthRequest, OidcAuthUrl, OidcResponse,
    OidcState, OidcUser, OidcUserInfo, OidcUserStatus,
};

use base64::prelude::{Engine as _, BASE64_STANDARD};
use rocket::{
    self, figment::Figment, get, post, response::status, serde::json::Json, Build, Rocket, State,
};
pub use state::ApiState;
use utils::{
    unwrap_or_return, uuid_into_guid, AbTagRenameRequest, AddUserRequest,
    AddressBook, EnableUserRequest, DeleteUserRequest, GroupsResponse, PeersResponse,
    SoftwareVersionResponse, UpdateUserRequest, UserList,
};
use utils::{
    AbGetResponse, AbRequest, AuditRequest, CurrentUserRequest, CurrentUserResponse,
    HeartbeatRequest, HeartbeatResponse, LoginReply, LoginRequest, LogoutReply, UserInfo, UsersResponse,
    Strategy, StrategySummary, UpdateStrategyRequest,
};

type AuthenticatedUser = state::AuthenticatedUser<BearerAuthToken>;
type AuthenticatedAdmin = state::AuthenticatedAdmin<BearerAuthToken>;

use rocket_okapi::okapi::schemars;
use rocket_okapi::{openapi, openapi_get_routes_spec};
use uuid::Uuid;

use include_dir::{include_dir, Dir};

pub struct CORS;

#[rocket::async_trait]
impl Fairing for CORS {
    fn info(&self) -> Info {
        Info {
            name: "Add CORS headers to responses",
            kind: Kind::Response,
        }
    }

    async fn on_response<'r>(&self, _request: &'r Request<'_>, response: &mut Response<'r>) {
        response.set_header(Header::new("Access-Control-Allow-Origin", "*"));
        response.set_header(Header::new(
            "Access-Control-Allow-Methods",
            "POST, GET, PUT, DELETE, OPTIONS",
        ));
        response.set_header(Header::new("Access-Control-Allow-Headers", "*"));
        response.set_header(Header::new("Access-Control-Allow-Credentials", "true"));
    }
}

/// Liveness probe: answered while the server handles requests.
#[get("/livez")]
fn livez() -> Status {
    Status::Ok
}

/// Readiness probe: started and not draining. Every pod shares the database, so its health is
/// no reason to route away from this one; requests fail fast while it is down.
#[get("/readyz")]
fn readyz(drain: &State<Arc<Drain>>) -> Status {
    if drain.draining.load(Ordering::Relaxed) {
        Status::ServiceUnavailable
    } else {
        Status::Ok
    }
}

#[get("/readyz")]
fn startup_readyz() -> Status {
    Status::ServiceUnavailable
}

/// Quiet time after SIGTERM before the server stops: proxies route to a stopping pod until they notice.
const DRAIN_QUIET: Duration = Duration::from_secs(5);
/// Upper bound on draining, so a client that never stops calling cannot hold the pod.
const DRAIN_MAX: Duration = Duration::from_secs(25);

/// SIGTERM state: `/readyz` fails while requests are still served, until none arrived for `DRAIN_QUIET`.
pub struct Drain {
    draining: AtomicBool,
    started: Instant,
    /// Milliseconds since `started` of the last request other than a probe.
    last_request_ms: AtomicU64,
}

impl Drain {
    fn new() -> Self {
        Drain { draining: AtomicBool::new(false), started: Instant::now(), last_request_ms: AtomicU64::new(0) }
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Waits until requests stop for `quiet`, at most `max`, or until `stop` resolves.
    async fn wait_quiet(&self, quiet: Duration, max: Duration, stop: impl std::future::Future<Output = ()>) {
        self.draining.store(true, Ordering::Relaxed);
        let begun = Instant::now();
        let quiet_ms = u64::try_from(quiet.as_millis()).unwrap_or(u64::MAX);
        let wait = async {
            loop {
                tokio::time::sleep(Duration::from_millis(200)).await;
                let idle = self.now_ms().saturating_sub(self.last_request_ms.load(Ordering::Relaxed));
                if (idle >= quiet_ms && begun.elapsed() >= quiet) || begun.elapsed() >= max {
                    break;
                }
            }
        };
        tokio::select! {
            _ = wait => {}
            _ = stop => log::info!("second signal: stopping now"),
        }
    }
}

/// Our info logs and the `access` lines; Rocket only for warnings and errors (its launch line is a warning).
pub const DEFAULT_LOG_FILTER: &str = "info,rocket=warn";

fn is_probe(path: &str) -> bool {
    matches!(path, "/livez" | "/readyz")
}

/// One `access` log line per request, without the query string (it can carry tokens); probes are skipped.
fn access_line(method: &str, path: &str, status: u16, elapsed: std::time::Duration) -> Option<String> {
    (!is_probe(path)).then(|| format!("{method} {path} {status} {}ms", elapsed.as_millis()))
}

struct RequestStart(std::time::Instant);

struct AccessLog;

#[async_trait]
impl Fairing for AccessLog {
    fn info(&self) -> Info {
        Info { name: "access log", kind: Kind::Request | Kind::Response }
    }

    async fn on_request(&self, req: &mut Request<'_>, _data: &mut rocket::Data<'_>) {
        req.local_cache(|| RequestStart(std::time::Instant::now()));
    }

    async fn on_response<'r>(&self, req: &'r Request<'_>, res: &mut Response<'r>) {
        let start = req.local_cache(|| RequestStart(std::time::Instant::now())).0;
        if let Some(line) = access_line(req.method().as_str(), req.uri().path().as_str(), res.status().code, start.elapsed()) {
            log::info!(target: "access", "{line}");
        }
    }
}

/// Records request times and turns SIGTERM into a drain.
struct DrainFairing(Arc<Drain>);

#[async_trait]
impl Fairing for DrainFairing {
    fn info(&self) -> Info {
        Info { name: "drain on SIGTERM", kind: Kind::Request | Kind::Liftoff }
    }

    async fn on_request(&self, req: &mut Request<'_>, _data: &mut rocket::Data<'_>) {
        if !is_probe(req.uri().path().as_str()) {
            self.0.last_request_ms.store(self.0.now_ms(), Ordering::Relaxed);
        }
    }

    async fn on_liftoff(&self, rocket: &Rocket<rocket::Orbit>) {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            let (Ok(mut term), Ok(mut int)) = (signal(SignalKind::terminate()), signal(SignalKind::interrupt())) else {
                log::error!("cannot listen for SIGTERM; stopping on signals is left to the OS");
                return;
            };
            let shutdown = rocket.shutdown();
            let drain = self.0.clone();
            tokio::spawn(async move {
                tokio::select! {
                    _ = term.recv() => {}
                    _ = int.recv() => {
                        shutdown.notify();
                        return;
                    }
                }
                log::info!("SIGTERM: draining, /readyz fails until requests stop");
                let again = async {
                    tokio::select! {
                        _ = term.recv() => {}
                        _ = int.recv() => {}
                    }
                };
                drain.wait_quiet(DRAIN_QUIET, DRAIN_MAX, again).await;
                log::info!("drained: stopping");
                shutdown.notify();
            });
        }
    }
}

/// Answers probes on the API port while the database connects and migrates.
pub fn startup_probe_rocket(figment: Figment) -> Rocket<Build> {
    // Leave SIGTERM at its default so it still stops the process while the database is down.
    let figment = figment.merge(("shutdown.ctrlc", false)).merge(("shutdown.signals", Vec::<String>::new()));
    rocket::custom(figment).mount("/", routes![livez, startup_readyz])
}

/// Serves `startup_probe_rocket` until the returned handle is notified; await the task before binding the port again.
pub async fn serve_startup_probes(
    figment: Figment,
) -> Result<(rocket::Shutdown, tokio::task::JoinHandle<()>), rocket::Error> {
    let rocket = startup_probe_rocket(figment).ignite().await?;
    let shutdown = rocket.shutdown();
    let addr = (rocket.config().address, rocket.config().port);
    let task = tokio::spawn(async move {
        if let Err(e) = rocket.launch().await {
            log::error!("startup probes: {e}");
        }
        // Rocket drops its listener a moment after launch returns; the next server must find the port free.
        for _ in 0..100 {
            if tokio::net::TcpListener::bind(addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    });
    Ok((shutdown, task))
}

/// # Answers to OPTIONS requests
#[openapi(tag = "Cors")]
#[options("/<_path..>")]
async fn options(_path: PathBuf) -> Result<(), std::io::Error> {
    Ok(())
}

/// Read the required database URL.
pub fn database_url_from_env() -> Result<String, String> {
    std::env::var("DATABASE_URL")
        .ok()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| "DATABASE_URL is required (postgres://user:pass@host:5432/db)".to_string())
}

/// The API routes and their OpenAPI spec. The spec is not served; `rustdesk-api openapi`
/// prints it, e.g. for the web console client codegen.
pub fn api_routes() -> (Vec<rocket::Route>, rocket_okapi::okapi::openapi3::OpenApi) {
    openapi_get_routes_spec![
        options,
        login,
        login_options,
        ab_get,
        ab_post,
        ab,
        current_user,
        audit,
        audit_conn,
        audit_conn_active,
        audit_note,
        audit_file,
        audit_alarm,
        audit_clipboard,
        audit_ref,
        audits_conn,
        audits_conn_detail,
        audits_conn_disconnect,
        peer_reset_key,
        peer_admission,
        device_disable,
        device_enable,
        peer_admission_check,
        admission_webhook_info,
        audit_retention_get,
        audit_retention_put,
        audit_export_get,
        overview,
        audit_export_settings_put,
        audit_export_start,
        audit_export_stop,
        audit_export_test,
        audits_file,
        audits_alarm,
        audits_clipboard,
        audits_console,
        audits_login,
        logout,
        heartbeat,
        sysinfo,
        groups,
        group_get,
        group_add,
        group_delete,
        group_update,
        users,
        users_client,
        user_add,
        user_delete,
        user_enable,
        user_update,
        peers,
        peer_list,
        peer_detail,
        viewers,
        strategies,
        strategy_get,
        strategy_update,
        strategy_repush,
        oidc_auth,
        oidc_token,
        ab_peer_add,
        ab_peer_update,
        ab_peer_delete,
        ab_peers,
        ab_personal,
        ab_tags,
        ab_tag_add,
        ab_tag_update,
        ab_tag_rename,
        ab_tag_delete,
        ab_shared,
        ab_shared_add,
        ab_shared_delete,
        ab_shared_name,
        ab_settings,
        ab_rules,
        ab_rule_add,
        ab_rule_delete,
        software_version,
        webconsole_index,
        webconsole_index_html,
        // webconsole_assets,
    ]
}

pub async fn build_rocket(figment: Figment, db_url: &str) -> Rocket<Build> {
    build_rocket_with_db(figment, db_url).await
}

/// The server's external origin from `PUBLIC_URL`; required, since request headers can be forged.
pub struct PublicUrl(pub String);

/// The admission webhook, when `ADMISSION_WEBHOOK_URL` is set (design-device-admission.md §5).
pub struct WebhookState(pub Option<Arc<admission_webhook::AdmissionWebhook>>);

/// Asks the webhook about device `id` in the background; the caller does not wait.
fn spawn_admission_check(state: &ApiState, webhook: &WebhookState, id: &str) {
    let Some(w) = webhook.0.clone() else { return };
    let store = state.admission_store();
    let id = id.to_string();
    tokio::spawn(async move {
        // At most one device-triggered call per device every 30 s, across replicas (the claim is in the database).
        if store.claim_background_call(&id).await {
            w.check(&store, &id).await;
        }
    });
}

pub async fn build_rocket_with_db(figment: Figment, db_path: &str) -> Rocket<Build> {
    let state = ApiState::new_with_db(db_path).await;
    let purger = state.audit_purger();
    let public_url = figment.extract_inner::<String>("public_url").ok().and_then(|v| parse_public_url(&v).ok());

    // SIGTERM is handled by `Drain`, which stops Rocket once proxies have moved on.
    let figment = figment.merge(("shutdown.ctrlc", false)).merge(("shutdown.signals", Vec::<String>::new()));
    let drain = Arc::new(Drain::new());
    let webhook = admission_webhook::AdmissionWebhook::from_env();
    let export = audit_export::sender::ExportTarget::from_figment(&figment)
        .map(|t| audit_export::sender::OtlpSender::new(&t))
        .transpose()
        .map(audit_export::AuditExport::new);
    let purger = purger.with_export_configured(export.as_ref().is_ok_and(|e| e.endpoint().is_some()));
    let rocket = rocket::custom(figment)
        .attach(CORS)
        .attach(AccessLog)
        .attach(DrainFairing(drain.clone()))
        .mount("/", api_routes().0)
        .mount("/",routes![
            favicon,
            webconsole_vue,
            oidc_callback,
            oidc_callback_error,
            livez,
            readyz,
        ])
        .manage(state)
        .manage(drain);
    let rocket = match webhook {
        Ok(w) => rocket.manage(WebhookState(w.map(Arc::new))),
        Err(e) => rocket.attach(rocket::fairing::AdHoc::try_on_ignite("ADMISSION_WEBHOOK", move |r| async move {
            log::error!("{e}");
            Err(r)
        })),
    };
    let rocket = match public_url {
        Some(url) => rocket.manage(PublicUrl(url)),
        None => rocket.attach(rocket::fairing::AdHoc::try_on_ignite("PUBLIC_URL", |r| async {
            log::error!("PUBLIC_URL is required: the origin clients reach this server at, e.g. https://rustdesk.example.com");
            Err(r)
        })),
    };
    let rocket = match export {
        Ok(export) => rocket
            .manage(export)
            .attach(rocket::fairing::AdHoc::on_liftoff("audit export", |rocket| Box::pin(async move {
                if let (Some(export), Some(state)) = (rocket.state::<audit_export::AuditExport>(), rocket.state::<ApiState>()) {
                    export.refresh_flag(&state.audit_export_store()).await;
                    export.spawn(state.audit_export_store());
                }
            })))
            .attach(rocket::fairing::AdHoc::on_shutdown("audit export", |rocket| Box::pin(async move {
                if let Some(export) = rocket.state::<audit_export::AuditExport>() {
                    export.shutdown().await;
                }
            }))),
        Err(e) => rocket.attach(rocket::fairing::AdHoc::try_on_ignite("AUDIT_EXPORT", move |r| async move {
            log::error!("{e}");
            Err(r)
        })),
    };

    let rocket = rocket.attach(rocket::fairing::AdHoc::on_liftoff("audit purge", move |_| Box::pin(async move {
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(3600));
            loop {
                tick.tick().await;
                match purger.run(false).await {
                    Ok(Some(counts)) => log::info!("audit purge: {}", counts.iter().map(|(k, n)| format!("{} {n}", k.key())).collect::<Vec<_>>().join(", ")),
                    Ok(None) => log::debug!("audit purge: another replica holds the lock"),
                    Err(e) => log::error!("{e}"),
                }
            }
        });
    })));

    #[cfg(feature = "ui")]
    {
        rocket = ui::update_rocket(rocket);
    }

    rocket
}

/// # User Login (disabled)
///
/// Password login is disabled; this endpoint always returns 401 Unauthorized.
/// Log in through OIDC (`/api/oidc/auth`) instead. The route stays so that
/// clients which still show a password form get a clear rejection.
#[openapi(tag = "login")]
#[post("/api/login", format = "application/json", data = "<request>")]
async fn login(
    request: Json<LoginRequest>,
) -> Result<Json<LoginReply>, status::Unauthorized<()>> {
    // Password login is disabled: only OIDC issues sessions.
    log::info!("rejected password login for {:?}", request.username);
    Err(status::Unauthorized::<()>(()))
}

/// # Get the User's Legacy Address Book
///
/// This function is an API endpoint that allows an authenticated user to retrieve their legacy address book. <br>
/// The Legacy Address Book is the address book that was used in the previous version of SCTGDesk. <br>
/// Rustdesk client uses the legacy address book if it cannot find the new one <br>
/// It is tagged with "address book legacy" for OpenAPI documentation.
///
/// ## Parameters
///
/// - none
///
/// ## Returns
///
/// If successful, this function returns a `Json<AbGetResponse>` object, which includes the legacy address book information.  <br>
/// If the user is not authorized, this function returns a `status::Unauthorized` error.  <br>
///
/// ## Errors
///
/// This function will return an error if the user is not authorized.
///
#[openapi(tag = "address book legacy")]
#[get("/api/ab", format = "application/json")]
async fn ab_get(
    state: &State<ApiState>,
    user: AuthenticatedUser,
) -> Result<Json<AbGetResponse>, status::Unauthorized<()>> {
    ab_get_handler(state, user).await
}

/// # Get the User's Address Book
///
/// This function is an API endpoint that allows an authenticated user to retrieve their address book.
/// It is tagged with "address book" for OpenAPI documentation.
///
/// ## Parameters
///
/// - none
///
/// ## Returns
///
/// If successful, this function returns a `Json<AbGetResponse>` object, which includes the address book information.  <br>
/// If the user is not authorized, this function returns a `status::Unauthorized` error.  <br>
///
/// ## Errors
///
/// This function will return an error if the user is not authorized.
///
/// # Example
///
/// POST /api/ab/get
#[openapi(tag = "address book")]
#[post("/api/ab/get", format = "application/json")]
async fn ab_post(
    state: &State<ApiState>,
    user: AuthenticatedUser,
) -> Result<Json<AbGetResponse>, status::Unauthorized<()>> {
    ab_get_handler(state, user).await
}

/// Common handler for the user's address book
///
/// # Arguments
///
/// * `state` - The API state
/// * `user` - The authenticated user supplied via a Bearer token
///
/// # Returns
///
/// The user's address book in JSON format
async fn ab_get_handler(
    state: &State<ApiState>,
    user: AuthenticatedUser,
) -> Result<Json<AbGetResponse>, status::Unauthorized<()>> {
    log::debug!("ab get");

    // Get the user's address book from the state
    let abi = state
        .get_user_address_book(user.info.user_id)
        .await
        .unwrap_or_else(|| AddressBook::empty());

    let error = if abi.ab.is_empty() { Some(true) } else { None };
    // Create the reply with the address book and a timestamp
    let reply = AbGetResponse {
        error: error,
        updated_at: if error.is_some() {
            Some("now".to_string())
        } else {
            None
        },
        data: abi.ab,
    };

    // Debug log the reply
    log::debug!("ab get reply: {:?}", Json(&reply));

    // Return the reply as JSON
    Ok(Json(reply))
}

/// Set the user's address book
#[openapi(tag = "address book legacy")]
#[post("/api/ab", format = "application/json", data = "<request>")]
async fn ab(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    request: Json<AbRequest>,
) -> Result<(), Status> {
    log::debug!("ab: {:?}", request);

    let ab = request.data.clone();

    log::debug!("new ab: {:?}", &ab);

    let ab = AddressBook {
        ab,
        ..Default::default()
    };

    state
        .set_user_address_book(user.info.user_id, ab)
        .await
        .ok_or(Status::InternalServerError)
}

/// # Get the Current User
///
/// This function is an API endpoint that allows an authenticated user to retrieve their current user information.
/// It is tagged with "user" for OpenAPI documentation.
///
/// ## Parameters
///
/// - `request`: The request data, which includes the current user information.  <br>
///
/// ## Returns
///
/// If successful, this function returns a `Json<CurrentUserResponse>` object, which includes the current user information.  <br>
/// If the user is not authorized, this function returns a `status::Unauthorized` error.  <br>
///
/// ## Errors
///
/// This function will return an error if the user is not authorized.
#[openapi(tag = "user")]
#[post("/api/currentUser", format = "application/json", data = "<request>")]
async fn current_user(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    request: Json<CurrentUserRequest>,
) -> Result<Json<CurrentUserResponse>, status::Unauthorized<()>> {
    log::debug!("current_user authenticated request: {:?}", request);

    let username = unwrap_or_return!(state
        .get_current_user_name(&user.info)
        .await
        .ok_or(Err(status::Unauthorized::<()>(()))));
    // Clients send their uuid base64-encoded; logins store it decoded.
    if let Some(uuid) = BASE64_STANDARD.decode(&request.uuid).ok().and_then(|b| String::from_utf8(b).ok()) {
        state.touch_viewer_device(&request.id, &uuid, &user.info.user_id).await;
    }

    let reply = CurrentUserResponse {
        error: false,
        data: UserInfo {
            name: username,
            ..Default::default()
        },
    };

    log::debug!("current_user reply: {:?}", reply);
    Ok(Json(reply))
}

/// Audit (legacy endpoint, delegates to conn handler)
#[openapi(tag = "audit")]
#[post("/api/audit", format = "application/json", data = "<request>")]
async fn audit(_state: &State<ApiState>, request: Json<AuditRequest>) {
    log::debug!("audit: {:?}", request);
}

/// Audit connection events
///
/// Answers an empty body once the record is stored and `{"error": ...}` otherwise; the client
/// retries on any non-empty body (docs/audit-api-spec.md §2.3).
#[openapi(tag = "audit")]
#[post("/api/audit/conn", format = "application/json", data = "<request>")]
async fn audit_conn(
    state: &State<ApiState>,
    request: device_call::SignedDevice<utils::AuditConnRequest>,
) -> String {
    log::debug!("audit_conn: {:?}", request);
    let stored = state.audit_conn(&request).await;
    match stored {
        Some(()) => String::new(),
        None => r#"{"error":"audit record not stored"}"#.to_owned(),
    }
}

/// Query active audit connection
#[openapi(tag = "audit")]
#[get("/api/audit/conn/active?<id>&<session_id>&<conn_type>")]
async fn audit_conn_active(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    id: &str,
    session_id: &str,
    conn_type: &str,
) -> String {
    log::debug!("audit_conn_active: id={}, session_id={}, conn_type={}", id, session_id, conn_type);
    let result = state.find_active_audit_conn(id, session_id, conn_type, &user.info.user_id).await;
    match result {
        Some(guid) => serde_json::to_string(&guid).unwrap_or_default(),
        None => serde_json::to_string("").unwrap_or_default(),
    }
}

/// # Set an end-of-session note
///
/// Spec §8: the viewer's note for the connection `guid` came from `GET /api/audit/conn/active`.
#[openapi(tag = "audit")]
#[put("/api/audit", format = "application/json", data = "<request>")]
async fn audit_note(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    request: Json<utils::AuditNoteRequest>,
) -> Result<(), Status> {
    match state.set_audit_note(&request.guid, &request.note, &user.info.user_id).await {
        Ok(()) => Ok(()),
        Err(state::AuditNoteError::BadGuid) => Err(Status::BadRequest),
        Err(state::AuditNoteError::NotFound) => Err(Status::NotFound),
        Err(state::AuditNoteError::Db) => Err(Status::InternalServerError),
    }
}

/// Audit file transfer events
///
/// Answers an empty body once the record is stored and `{"error": ...}` otherwise; the client
/// retries on any non-empty body (docs/audit-api-spec.md §2.3).
#[openapi(tag = "audit")]
#[post("/api/audit/file", format = "application/json", data = "<request>")]
async fn audit_file(
    state: &State<ApiState>,
    request: device_call::SignedDevice<utils::AuditFileRequest>,
) -> String {
    log::debug!("audit_file: {:?}", request);
    let stored = state.audit_file(&request).await;
    match stored {
        Some(()) => String::new(),
        None => r#"{"error":"audit record not stored"}"#.to_owned(),
    }
}

/// Audit alarm events
///
/// Answers an empty body once the record is stored and `{"error": ...}` otherwise; the client
/// retries on any non-empty body (docs/audit-api-spec.md §2.3).
#[openapi(tag = "audit")]
#[post("/api/audit/alarm", format = "application/json", data = "<request>")]
async fn audit_alarm(
    state: &State<ApiState>,
    request: device_call::SignedDevice<utils::AuditAlarmRequest>,
) -> String {
    log::debug!("audit_alarm: {:?}", request);
    let stored = state.audit_alarm(&request).await;
    match stored {
        Some(()) => String::new(),
        None => r#"{"error":"audit record not stored"}"#.to_owned(),
    }
}

/// # Mint a connection audit ref
///
/// Called by hbbs with the viewer's token (audit-api-spec §11) and the device it connects to.
/// The ref names the caller only, so any logged-in user may mint one; it attributes only
/// records of `target`. With `SAME_USER_ACCESS=Y`, `same_user` and `owner_pk` tell `target`
/// that the caller is its owner.
// no body, so no format: Rocket 0.5 404s a POST with a format guard and no Content-Type
#[openapi(tag = "audit")]
#[post("/api/audit/ref?<target>")]
async fn audit_ref(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    target: &str,
) -> Result<Json<utils::AuditRefResponse>, Status> {
    if target.is_empty() {
        return Err(Status::BadRequest);
    }
    let conn_ref = state.mint_audit_conn_ref(&user.info.user_id, target).await.ok_or(Status::InternalServerError)?;
    let owner_pk = state.same_user_owner_pk(same_user_access(), &user.info.user_id, target).await;
    Ok(Json(utils::AuditRefResponse {
        conn_ref,
        same_user: owner_pk.is_some(),
        owner_pk: owner_pk.map(|pk| BASE64_STANDARD.encode(pk)).unwrap_or_default(),
    }))
}

/// `created_at` filter format (audit-api-spec.md §9.1): UTC `YYYY-MM-DD HH:MM:SS.000`.
/// No `chrono` dependency in this crate (only via sqlx's feature), so validate by hand.
fn is_valid_audit_created_at(s: &str) -> bool {
    let b = s.as_bytes();
    let digit = |i: usize| b.get(i).is_some_and(u8::is_ascii_digit);
    b.len() == 23
        && (0..4).all(digit) && b[4] == b'-'
        && (5..7).all(digit) && b[7] == b'-'
        && (8..10).all(digit) && b[10] == b' '
        && (11..13).all(digit) && b[13] == b':'
        && (14..16).all(digit) && b[16] == b':'
        && (17..19).all(digit) && b[19] == b'.'
        && (20..23).all(digit)
}

/// `(offset, limit)` for the Pro paging parameters: pages from 1, 10 rows by default, at most 1000.
fn page(current: Option<i64>, page_size: Option<i64>) -> (i64, i64) {
    let limit = page_size.unwrap_or(10).clamp(1, 1000);
    (current.unwrap_or(1).max(1).saturating_sub(1).saturating_mul(limit), limit)
}

/// An empty query parameter means no filter.
fn non_empty(v: Option<&str>) -> Option<&str> {
    v.filter(|v| !v.is_empty())
}

/// Shared `current`/`pageSize`/`created_at` handling for `GET /api/audits/*` (audit-api-spec.md §9.1).
fn audit_query(
    current: Option<i64>,
    page_size: Option<i64>,
    created_at: Option<String>,
    pattern: Option<String>,
    conn_type: Option<i16>,
) -> Result<utils::AuditQuery, (Status, String)> {
    if let Some(t) = &created_at {
        if !is_valid_audit_created_at(t) {
            return Err((Status::BadRequest, format!("invalid created_at {t:?}")));
        }
    }
    let (offset, limit) = page(current, page_size);
    Ok(utils::AuditQuery {
        offset,
        limit,
        created_at,
        pattern,
        conn_type,
    })
}

/// # Connection audit log
///
/// Pro-compatible (`audits.py conn`): newest first; `remote` matches the device ID or hostname (LIKE);
/// ours: `user`, `viewer` (LIKE), `from`/`to` (Unix seconds, connections open in that range).
#[openapi(tag = "audit")]
#[allow(non_snake_case)]
#[get("/api/audits/conn?<current>&<pageSize>&<created_at>&<remote>&<conn_type>&<user>&<viewer>&<from>&<to>")]
async fn audits_conn(
    state: &State<ApiState>,
    _user: AuthenticatedAdmin,
    current: Option<i64>,
    pageSize: Option<i64>,
    created_at: Option<String>,
    remote: Option<String>,
    conn_type: Option<i16>,
    user: Option<String>,
    viewer: Option<String>,
    from: Option<String>,
    to: Option<String>,
) -> Result<Json<utils::AuditPage<utils::AuditConnLog>>, (Status, String)> {
    let q = audit_query(current, pageSize, created_at, remote, conn_type)?;
    let seconds = |name: &str, v: Option<String>| -> Result<Option<i64>, (Status, String)> {
        v.map(|s| {
            s.parse::<i64>().ok().filter(|t| (0..=253_402_300_799).contains(t)).ok_or((Status::BadRequest, format!("invalid {name} {s:?}")))
        })
        .transpose()
    };
    let f = utils::AuditConnFilter { user, viewer, from: seconds("from", from)?, to: seconds("to", to)? };
    state
        .list_audit_conns(&q, &f)
        .await
        .map(|(total, data)| Json(utils::AuditPage { total, data }))
        .ok_or((Status::InternalServerError, "cannot read audit log".to_string()))
}

/// # One connection with its records
///
/// Ours: the connection and its events, file, clipboard and alarm records, oldest first, at most 1000.
/// 404 for an unknown connection.
#[openapi(tag = "audit")]
#[get("/api/audits/conn/<guid>", rank = 2)]
async fn audits_conn_detail(
    state: &State<ApiState>,
    _user: AuthenticatedAdmin,
    guid: &str,
) -> Result<Json<utils::AuditConnDetail>, Status> {
    let row = utils::uuid_into_guid(guid).ok_or(Status::NotFound)?;
    match state.get_audit_conn_detail(&row).await {
        Some(Some(d)) => Ok(Json(d)),
        Some(None) => Err(Status::NotFound),
        None => Err(Status::InternalServerError),
    }
}

/// # Disconnect a connection
///
/// Marks an active connection; its device closes it on its next heartbeat (audit-api-spec.md §10).
/// 404 for an unknown connection, 409 when it has already ended.
// no body, so no format: Rocket 0.5 404s a POST with a format guard and no Content-Type
#[openapi(tag = "audit")]
#[post("/api/audits/conn/<guid>/disconnect")]
async fn audits_conn_disconnect(state: &State<ApiState>, user: AuthenticatedAdmin, guid: &str) -> Result<(), Status> {
    let row = utils::uuid_into_guid(guid).ok_or(Status::NotFound)?;
    let target = state.request_disconnect(&row).await.ok_or(Status::NotFound)?;
    if target.ended {
        return Err(Status::Conflict);
    }
    if target.marked {
        state
            .log_console(
                Some(&user.info.user_id),
                utils::console_log::TYP_DEVICE,
                utils::console_log::IOP_DISCONNECT_DEVICE,
                serde_json::json!({ "device": target.device, "conn_id": target.conn_id, "viewer": target.viewer, "user": target.user }),
            )
            .await;
    }
    Ok(())
}

/// # Reset a device's key
///
/// Admin-only. Empties the key hbbs registered for device `id` and its owner, so the device's
/// next registration sets a new key (design-device-key-change.md). 404 for an unknown device.
// no body, so no format: Rocket 0.5 404s a POST with a format guard and no Content-Type
#[openapi(tag = "peer")]
#[post("/api/peers/<id>/reset-key")]
async fn peer_reset_key(state: &State<ApiState>, user: AuthenticatedAdmin, id: &str) -> Result<(), Status> {
    let had_key = state.reset_device_key(id).await.ok_or(Status::InternalServerError)?.ok_or(Status::NotFound)?;
    if had_key {
        state
            .log_console(
                Some(&user.info.user_id),
                utils::console_log::TYP_DEVICE,
                utils::console_log::IOP_RESET_DEVICE_KEY,
                serde_json::json!({ "device": id }),
            )
            .await;
    }
    Ok(())
}

/// # Set a device's admission state
///
/// Admin-only. With DEVICE_ADMISSION=Y only admitted devices can be controlled
/// (design-device-admission.md). 404 for an unknown device.
#[openapi(tag = "peer")]
#[post("/api/peers/<id>/admission", format = "application/json", data = "<request>")]
async fn peer_admission(
    state: &State<ApiState>,
    user: AuthenticatedAdmin,
    id: &str,
    request: Json<utils::AdmissionRequest>,
) -> Result<(), Status> {
    let admission = request.admission;
    let old = state.set_device_admission(id, admission, &user.username).await.ok_or(Status::InternalServerError)?.ok_or(Status::NotFound)?;
    if old != admission {
        state
            .log_console(Some(&user.info.user_id), utils::console_log::TYP_DEVICE, utils::console_log::iop_for_admission(admission), serde_json::json!({ "device": id }))
            .await;
    }
    Ok(())
}

/// Sets a device's enabled flag and logs a change.
async fn set_device_enabled(state: &ApiState, user: &AuthenticatedAdmin, guid: &str, enabled: bool) -> Result<(), Status> {
    let status = i16::from(enabled);
    let (id, old) = state.set_device_status(guid, status).await.ok_or(Status::InternalServerError)?.ok_or(Status::NotFound)?;
    if old != status {
        let iop = if enabled { utils::console_log::IOP_ENABLE_DEVICES } else { utils::console_log::IOP_DISABLE_DEVICES };
        state.log_console(Some(&user.info.user_id), utils::console_log::TYP_DEVICE, iop, serde_json::json!({ "device": id })).await;
    }
    Ok(())
}

/// # Disable a device
///
/// Admin-only. Sets the device's enabled flag to 0: hbbs refuses connections to it. 404 for an unknown guid.
#[openapi(tag = "peer")]
#[post("/api/devices/<guid>/disable")]
async fn device_disable(state: &State<ApiState>, user: AuthenticatedAdmin, guid: &str) -> Result<(), Status> {
    set_device_enabled(state, &user, guid, false).await
}

/// # Enable a device
///
/// Admin-only. Sets the device's enabled flag to 1. 404 for an unknown guid.
#[openapi(tag = "peer")]
#[post("/api/devices/<guid>/enable")]
async fn device_enable(state: &State<ApiState>, user: AuthenticatedAdmin, guid: &str) -> Result<(), Status> {
    set_device_enabled(state, &user, guid, true).await
}

/// Result of an admission webhook check.
#[derive(serde::Serialize, rocket_okapi::JsonSchema)]
struct AdmissionCheckResponse {
    result: String,
}

/// Admission webhook settings.
#[derive(serde::Serialize, rocket_okapi::JsonSchema)]
struct AdmissionWebhookInfo {
    /// `DEVICE_ADMISSION=Y`: only admitted devices can be controlled.
    device_admission: bool,
    enabled: bool,
    url: String,
    public_key: String,
}

/// # Ask the admission webhook about a device
///
/// Admin-only. Calls the webhook now for a pending device and returns its stored result
/// (design-device-admission.md §5). 404 unknown device, 503 no webhook, 409 not pending.
#[openapi(tag = "peer")]
#[post("/api/peers/<id>/admission-check")]
async fn peer_admission_check(
    state: &State<ApiState>,
    webhook: &State<WebhookState>,
    _user: AuthenticatedAdmin,
    id: &str,
) -> Result<Json<AdmissionCheckResponse>, Status> {
    let store = state.admission_store();
    if !store.is_registered(id).await {
        return Err(Status::NotFound);
    }
    let Some(w) = webhook.0.as_ref() else { return Err(Status::ServiceUnavailable) };
    let result = match w.check(&store, id).await {
        admission_webhook::CheckOutcome::NotPending => return Err(Status::Conflict),
        admission_webhook::CheckOutcome::Decided(utils::Admission::Admitted) => "admit".to_string(),
        admission_webhook::CheckOutcome::Decided(_) => "reject".to_string(),
        admission_webhook::CheckOutcome::NotApplied(a) => format!("{} (not applied)", if a == utils::Admission::Admitted { "admit" } else { "reject" }),
        admission_webhook::CheckOutcome::StillPending => "pending".to_string(),
        admission_webhook::CheckOutcome::Failed(e) => e,
    };
    Ok(Json(AdmissionCheckResponse { result }))
}

/// # Admission webhook settings
///
/// Admin-only. Whether device admission is on, whether a webhook is set, its URL and the public key receivers verify with.
#[openapi(tag = "peer")]
#[get("/api/admission/webhook")]
async fn admission_webhook_info(webhook: &State<WebhookState>, _user: AuthenticatedAdmin) -> Json<AdmissionWebhookInfo> {
    Json(match webhook.0.as_ref() {
        Some(w) => AdmissionWebhookInfo { device_admission: device_admission(), enabled: true, url: w.url().to_string(), public_key: w.public_key_b64() },
        None => AdmissionWebhookInfo { device_admission: device_admission(), enabled: false, url: String::new(), public_key: String::new() },
    })
}

/// Days every audit log is kept, the default and the last purge.
#[derive(serde::Serialize, rocket_okapi::JsonSchema)]
struct AuditRetentionResponse {
    /// 0 keeps every row.
    days: u32,
    default: u32,
    last_purge: Option<utils::retention::AuditPurgeRun>,
}

async fn audit_retention_response(state: &ApiState) -> Result<Json<AuditRetentionResponse>, (Status, String)> {
    let r = state.audit_retention().await.ok_or((Status::InternalServerError, "cannot read the policy".to_string()))?;
    let last_purge = state.audit_purge_last().await.ok_or((Status::InternalServerError, "cannot read the last purge".to_string()))?;
    Ok(Json(AuditRetentionResponse { days: r.days, default: utils::retention::DEFAULT_DAYS, last_purge }))
}

/// # Audit retention
///
/// Admin-only. Days every audit log is kept (0 keeps every row), the default and the last purge
/// (design-audit-retention.md).
#[openapi(tag = "audit")]
#[get("/api/audit/retention")]
async fn audit_retention_get(state: &State<ApiState>, _user: AuthenticatedAdmin) -> Result<Json<AuditRetentionResponse>, (Status, String)> {
    audit_retention_response(state).await
}

/// # Set audit retention
///
/// Admin-only. Days every audit log is kept: 0 keeps every row, otherwise 7 to 3650. 400 for a
/// value out of range; nothing is saved then.
#[openapi(tag = "audit")]
#[put("/api/audit/retention", format = "application/json", data = "<request>")]
async fn audit_retention_put(
    state: &State<ApiState>,
    user: AuthenticatedAdmin,
    request: Json<utils::retention::AuditRetentionUpdate>,
) -> Result<Json<AuditRetentionResponse>, (Status, String)> {
    let old = state.audit_retention().await.ok_or((Status::InternalServerError, "cannot read the policy".to_string()))?;
    let new = utils::retention::AuditRetention { days: request.days };
    new.validate().map_err(|e| (Status::BadRequest, e))?;
    state.set_audit_retention(&new).await.ok_or((Status::InternalServerError, "cannot save the policy".to_string()))?;
    state
        .log_console(
            Some(&user.info.user_id),
            utils::console_log::TYP_AUDIT,
            utils::console_log::IOP_UPDATE_AUDIT_RETENTION,
            serde_json::json!({ "old": old, "new": new }),
        )
        .await;
    log::info!("{} set audit retention: {:?}", user.username, new);
    audit_retention_response(state).await
}

async fn audit_export_response(
    state: &ApiState,
    export: &audit_export::AuditExport,
) -> Result<Json<utils::audit_export::AuditExportResponse>, (Status, String)> {
    let err = |m: &str| (Status::InternalServerError, m.to_string());
    let store = state.audit_export_store();
    let config = store.config().await.ok_or_else(|| err("cannot read the export settings"))?;
    let position = store.positions().await.ok_or_else(|| err("cannot read the export position"))?.filter(|p| p.epoch == config.epoch);
    let last_test = store.last_test().await.ok_or_else(|| err("cannot read the last test"))?;
    let last_purge = state.audit_purge_last().await.ok_or_else(|| err("cannot read the last purge"))?;
    let now = store.now().await.ok_or_else(|| err("cannot read the database time"))?;
    let endpoint = export.endpoint().map(str::to_owned);
    let failing = position.as_ref().is_some_and(|p| p.failing_since.is_some());
    let state_name = match (&endpoint, config.running, failing) {
        (None, _, _) => "not_configured",
        (_, false, _) => "stopped",
        (_, true, true) => "failing",
        (_, true, false) => "sending",
    };
    let lag_secs = position.as_ref().and_then(|p| p.through).filter(|_| config.running).map(|t| (now - t).num_seconds().max(0));
    Ok(Json(utils::audit_export::AuditExportResponse {
        endpoint,
        settings: config.settings,
        state: state_name.to_string(),
        running: config.running,
        position,
        lag_secs,
        last_test,
        purge_held: last_purge.map(|p| p.held).unwrap_or_default(),
    }))
}

/// # Dashboard overview
///
/// Admin only, ours (docs/design-console-dashboard.md). Device counts (total, online in the last
/// 60 seconds, pending admission), connections with no end, alarms of the last 24 hours, the audit
/// export state and lag, and the server switches set in the chart.
#[openapi(tag = "audit")]
#[get("/api/overview")]
async fn overview(
    state: &State<ApiState>,
    export: &State<audit_export::AuditExport>,
    webhook: &State<WebhookState>,
    _user: AuthenticatedAdmin,
) -> Result<Json<utils::Overview>, (Status, String)> {
    let counts = state.overview_counts().await.ok_or((Status::InternalServerError, "cannot read the counts".to_string()))?;
    let Json(exp) = audit_export_response(state, export).await?;
    Ok(Json(utils::Overview {
        counts,
        export_status: utils::OverviewExport { state: exp.state, lag_secs: exp.lag_secs },
        settings: utils::OverviewSettings {
            device_admission: device_admission(),
            admission_webhook: webhook.0.is_some(),
            same_user_access: same_user_access(),
            oauth2_create_user: state::oauth2_create_user(),
            audit_export: exp.endpoint.is_some(),
        },
    }))
}

/// # Audit export
///
/// Admin-only. Settings, state (`not_configured`, `stopped`, `sending`, `failing`), position, lag
/// and the last test of the OTLP audit export (design-audit-export.md).
#[openapi(tag = "audit")]
#[get("/api/audit/export")]
async fn audit_export_get(
    state: &State<ApiState>,
    export: &State<audit_export::AuditExport>,
    _user: AuthenticatedAdmin,
) -> Result<Json<utils::audit_export::AuditExportResponse>, (Status, String)> {
    audit_export_response(state, export).await
}

/// # Save audit export settings
///
/// Admin-only. Whether clipboard content goes out too, and the payload limit (16 to 2048 KiB);
/// never starts or stops sending. Logged to the console log (iop 33).
#[openapi(tag = "audit")]
#[put("/api/audit/export/settings", format = "application/json", data = "<request>")]
async fn audit_export_settings_put(
    state: &State<ApiState>,
    export: &State<audit_export::AuditExport>,
    user: AuthenticatedAdmin,
    request: Json<utils::audit_export::AuditExportSettingsUpdate>,
) -> Result<Json<utils::audit_export::AuditExportResponse>, (Status, String)> {
    let settings = request.validate().map_err(|e| (Status::BadRequest, e))?;
    let store = state.audit_export_store();
    let (old, new) = store.save_settings(&settings).await.ok_or((Status::InternalServerError, "cannot save the export settings".to_string()))?;
    state
        .log_console(Some(&user.info.user_id), utils::console_log::TYP_AUDIT, utils::console_log::IOP_UPDATE_AUDIT_EXPORT, serde_json::json!({ "old": old, "new": new }))
        .await;
    export.refresh_flag(&store).await;
    audit_export_response(state, export).await
}

/// # Start the audit export
///
/// Admin-only. `from`: `continue` (no gap), `now`, or an RFC 3339 time (history or a re-send, same
/// guids). While sending, a time moves the position ("Export from…"). 409 without an endpoint or
/// with nothing to continue. Logged to the console log (iop 34, or 36 while sending).
#[openapi(tag = "audit")]
#[post("/api/audit/export/start", format = "application/json", data = "<request>")]
async fn audit_export_start(
    state: &State<ApiState>,
    export: &State<audit_export::AuditExport>,
    user: AuthenticatedAdmin,
    request: Json<utils::audit_export::AuditExportStart>,
) -> Result<Json<utils::audit_export::AuditExportResponse>, (Status, String)> {
    if export.endpoint().is_none() {
        return Err((Status::Conflict, "no export endpoint is configured".to_string()));
    }
    let from = utils::audit_export::StartFrom::parse(&request.from).map_err(|e| (Status::BadRequest, e))?;
    let store = state.audit_export_store();
    let change = store.start(&from).await.map_err(|e| match e {
        state::StartError::Conflict(m) => (Status::Conflict, m),
        state::StartError::Db(m) => (Status::InternalServerError, m),
    })?;
    let iop = if change.old.running { utils::console_log::IOP_MOVE_AUDIT_EXPORT } else { utils::console_log::IOP_START_AUDIT_EXPORT };
    state
        .log_console(
            Some(&user.info.user_id),
            utils::console_log::TYP_AUDIT,
            iop,
            serde_json::json!({
                "from": request.from,
                "old": { "running": change.old.running, "position": change.old_position.map(|p| p.kinds) },
                "new": { "running": change.new.running, "position": change.new_position.kinds },
            }),
        )
        .await;
    export.refresh_flag(&store).await;
    log::info!("{} started the audit export from {}", user.username, request.from);
    audit_export_response(state, export).await
}

/// # Stop the audit export
///
/// Admin-only. The exporter writes its position and stops; logged to the console log (iop 35).
// no body, so no format: Rocket 0.5 404s a POST with a format guard and no Content-Type
#[openapi(tag = "audit")]
#[post("/api/audit/export/stop")]
async fn audit_export_stop(
    state: &State<ApiState>,
    export: &State<audit_export::AuditExport>,
    user: AuthenticatedAdmin,
) -> Result<Json<utils::audit_export::AuditExportResponse>, (Status, String)> {
    let store = state.audit_export_store();
    let (old, new) = store.stop().await.ok_or((Status::InternalServerError, "cannot save the export settings".to_string()))?;
    state
        .log_console(
            Some(&user.info.user_id),
            utils::console_log::TYP_AUDIT,
            utils::console_log::IOP_STOP_AUDIT_EXPORT,
            serde_json::json!({ "old": { "running": old.running }, "new": { "running": new.running } }),
        )
        .await;
    export.refresh_flag(&store).await;
    log::info!("{} stopped the audit export", user.username);
    audit_export_response(state, export).await
}

/// # Send an audit export test record
///
/// Admin-only. Sends one `rustdesk.audit.test` record, also while stopped; answers the HTTP status
/// and time, or the error. 409 without an endpoint. Logged to the console log (iop 37).
#[openapi(tag = "audit")]
#[post("/api/audit/export/test")]
async fn audit_export_test(
    state: &State<ApiState>,
    export: &State<audit_export::AuditExport>,
    user: AuthenticatedAdmin,
) -> Result<Json<utils::audit_export::ExportTestResult>, (Status, String)> {
    let Some(sender) = export.sender() else {
        return Err((Status::Conflict, "no export endpoint is configured".to_string()));
    };
    let result = audit_export::send_test(sender).await;
    if state.audit_export_store().put_last_test(&result).await.is_none() {
        log::error!("audit export: the last test was not saved");
    }
    state
        .log_console(
            Some(&user.info.user_id),
            utils::console_log::TYP_AUDIT,
            utils::console_log::IOP_TEST_AUDIT_EXPORT,
            serde_json::json!({ "ok": result.ok, "status": result.status, "millis": result.millis, "error": result.error }),
        )
        .await;
    Ok(Json(result))
}

/// Audit clipboard text that arrived on a device
///
/// Answers an empty body once the record is stored and `{"error": ...}` otherwise; the client
/// retries on any non-empty body (docs/audit-api-spec.md §2.3, §15).
#[openapi(tag = "audit")]
#[post("/api/audit/clipboard", format = "application/json", data = "<request>")]
async fn audit_clipboard(
    state: &State<ApiState>,
    export: &State<audit_export::AuditExport>,
    request: device_call::SignedDevice<utils::AuditClipboardRequest>,
) -> String {
    log::debug!("audit_clipboard: {:?}", request);
    match state.audit_clipboard(&request).await {
        Some(stored) => {
            if let Some(guid) = stored {
                export.content(&state.audit_export_store(), &guid, &request).await;
            }
            String::new()
        }
        None => r#"{"error":"audit record not stored"}"#.to_owned(),
    }
}

/// # Clipboard text audit log
///
/// Not in RustDesk Pro (audit-api-spec.md §15): newest first; `remote` is an SQL LIKE pattern.
/// Ours: `user` is an SQL LIKE pattern on the name of the record's user.
#[openapi(tag = "audit")]
#[allow(non_snake_case)]
#[get("/api/audits/clipboard?<current>&<pageSize>&<created_at>&<remote>&<user>")]
async fn audits_clipboard(
    state: &State<ApiState>,
    _user: AuthenticatedAdmin,
    current: Option<i64>,
    pageSize: Option<i64>,
    created_at: Option<String>,
    remote: Option<String>,
    user: Option<String>,
) -> Result<Json<utils::AuditPage<utils::AuditClipboardLog>>, (Status, String)> {
    let q = audit_query(current, pageSize, created_at, remote, None)?;
    state
        .list_audit_clipboards(&q, user.as_deref())
        .await
        .map(|(total, data)| Json(utils::AuditPage { total, data }))
        .ok_or((Status::InternalServerError, "cannot read audit log".to_string()))
}

/// # File transfer audit log
///
/// Pro-compatible (`audits.py file`): newest first; `remote` is an SQL LIKE pattern.
/// Ours: `user` is an SQL LIKE pattern on the name of the record's user.
#[openapi(tag = "audit")]
#[allow(non_snake_case)]
#[get("/api/audits/file?<current>&<pageSize>&<created_at>&<remote>&<user>")]
async fn audits_file(
    state: &State<ApiState>,
    _user: AuthenticatedAdmin,
    current: Option<i64>,
    pageSize: Option<i64>,
    created_at: Option<String>,
    remote: Option<String>,
    user: Option<String>,
) -> Result<Json<utils::AuditPage<utils::AuditFileLog>>, (Status, String)> {
    let q = audit_query(current, pageSize, created_at, remote, None)?;
    state
        .list_audit_files(&q, user.as_deref())
        .await
        .map(|(total, data)| Json(utils::AuditPage { total, data }))
        .ok_or((Status::InternalServerError, "cannot read audit log".to_string()))
}

/// # Security alarm audit log
///
/// Pro-compatible (`audits.py alarm`): newest first; `device` is an SQL LIKE pattern.
/// Ours: `user` is an SQL LIKE pattern on the name of the record's user.
#[openapi(tag = "audit")]
#[allow(non_snake_case)]
#[get("/api/audits/alarm?<current>&<pageSize>&<created_at>&<device>&<user>")]
async fn audits_alarm(
    state: &State<ApiState>,
    _user: AuthenticatedAdmin,
    current: Option<i64>,
    pageSize: Option<i64>,
    created_at: Option<String>,
    device: Option<String>,
    user: Option<String>,
) -> Result<Json<utils::AuditPage<utils::AuditAlarmLog>>, (Status, String)> {
    let q = audit_query(current, pageSize, created_at, device, None)?;
    state
        .list_audit_alarms(&q, user.as_deref())
        .await
        .map(|(total, data)| Json(utils::AuditPage { total, data }))
        .ok_or((Status::InternalServerError, "cannot read audit log".to_string()))
}

/// # Console audit log
///
/// Pro-compatible (`audits.py console`): one row per admin change, newest first; `operator` is an
/// SQL LIKE pattern on the user name (`CLI` for CLI rows).
#[openapi(tag = "audit")]
#[allow(non_snake_case)]
#[get("/api/audits/console?<current>&<pageSize>&<created_at>&<operator>")]
async fn audits_console(
    state: &State<ApiState>,
    _user: AuthenticatedAdmin,
    current: Option<i64>,
    pageSize: Option<i64>,
    created_at: Option<String>,
    operator: Option<String>,
) -> Result<Json<utils::AuditPage<utils::AuditConsoleLog>>, (Status, String)> {
    let q = audit_query(current, pageSize, created_at, operator, None)?;
    state
        .list_audit_consoles(&q)
        .await
        .map(|(total, data)| Json(utils::AuditPage { total, data }))
        .ok_or((Status::InternalServerError, "cannot read audit log".to_string()))
}

/// # Login audit log
///
/// One row per OIDC login that reached the callback, newest first. `user` is an SQL LIKE pattern
/// on the user name; `outcome` is exact: `ok`, `idp_denied`, `idp_error`, `inactive` or `refused`.
#[openapi(tag = "audit")]
#[allow(non_snake_case)]
#[get("/api/audits/login?<current>&<pageSize>&<created_at>&<user>&<outcome>")]
async fn audits_login(
    state: &State<ApiState>,
    _user: AuthenticatedAdmin,
    current: Option<i64>,
    pageSize: Option<i64>,
    created_at: Option<String>,
    user: Option<String>,
    outcome: Option<String>,
) -> Result<Json<utils::AuditPage<utils::AuditLoginLog>>, (Status, String)> {
    let q = audit_query(current, pageSize, created_at, user, None)?;
    state
        .list_audit_logins(&q, outcome.as_deref())
        .await
        .map(|(total, data)| Json(utils::AuditPage { total, data }))
        .ok_or((Status::InternalServerError, "cannot read audit log".to_string()))
}

/// # Log the User Out
///
/// This function is an API endpoint that allows an authenticated user to log out.
/// It is tagged with "login" for OpenAPI documentation.
///
/// ## Parameters
///
/// - `request`: The request data, which includes the current user information.  <br>
///
/// ## Returns
///
/// If successful, this function returns a `Json<LogoutReply>` object, which includes a success message.  <br>
/// If the user is not authorized, this function returns a `status::Unauthorized` error.  <br>
///
/// ## Errors
///
/// This function will return an error if the user is not authorized.
///
#[openapi(tag = "login")]
#[post("/api/logout", format = "application/json", data = "<request>")]
async fn logout(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    request: Json<CurrentUserRequest>,
) -> Result<Json<LogoutReply>, status::Unauthorized<()>> {
    log::debug!("logout: {:?}", request);

    let _ = unwrap_or_return!(state
        .user_logout(&user.info)
        .await
        .ok_or(Err(status::Unauthorized::<()>(()))));

    let reply = LogoutReply {
        data: String::new(),
    };

    Ok(Json(reply))
}

/// # Heartbeat
///
/// This function is an API endpoint that is frequently hit by the client at the /api/heartbeat endpoint.
/// It updates the `last_online` field of the peer.
/// It is tagged with "peer" for OpenAPI documentation.
///
/// ## Parameters
///
/// - `request`: The request data, which includes the heartbeat information.
///
/// ## Returns
///
/// the device policy when the device's `modified_at` differs from it.  <br>
#[openapi(tag = "peer")]
#[post("/api/heartbeat", format = "application/json", data = "<request>")]
async fn heartbeat(state: &State<ApiState>, export: &State<audit_export::AuditExport>, request: device_call::SignedDevice<HeartbeatRequest>) -> Json<HeartbeatResponse> {
    log::debug!("heartbeat: {:?}", request);
    let heartbeat = request.0;
    let device_modified_at = heartbeat.modified_at as i64;
    let disconnect = state.disconnects_for_heartbeat(&heartbeat).await;
    let admission = state.admission_for_heartbeat(device_admission(), &heartbeat.id, &heartbeat.uuid).await;
    let res = state.update_heartbeat(heartbeat).await;
    log::debug!("res: {:?}", res);
    let mut response = state.policy_for_heartbeat(device_modified_at).await;
    response.disconnect = disconnect;
    response.admission = admission;
    response.audit_content = export.flag.get();
    Json(response)
}

/// # Set the System Info
///
/// This function is an API endpoint that allows a connected client to update its system information.
/// It is tagged with "peer" for OpenAPI documentation.
///
/// ## Parameters
///
/// - `request`: The request data, which includes the system information.  
///
/// ## Returns
///
/// If successful, this function returns a `String` with the message "SYSINFO_UPDATED".  <br>
/// If the system info is not found, this function returns a `String` with the message "ID_NOT_FOUND".  <br>
///
/// ## Errors
///
/// This function will return an error if the system info is not found.
///
#[openapi(tag = "peer")]
#[post("/api/sysinfo", format = "application/json", data = "<request>")]
async fn sysinfo(state: &State<ApiState>, webhook: &State<WebhookState>, request: device_call::SignedDevice<utils::SystemInfo>) -> String {
    let sysinfo = request.0;
    let id = sysinfo.id.clone();
    let res = state.update_systeminfo(sysinfo).await;

    if res.is_none() {
        return "ID_NOT_FOUND".to_string();
    } else {
        if let Some(id) = id.as_deref() {
            spawn_admission_check(state, webhook, id);
        }
        return "SYSINFO_UPDATED".to_string();
    }
}

/// # Get the List of Users
///
/// Admin-only. One page of users ordered by name.
///
/// ## Parameters
///
/// - `current`: page number, from 1 (default 1).
/// - `pageSize`: users per page (default 10, at most 1000).
/// - `email`: exact email.
/// - `name`: exact name.
/// - `q`: case-insensitive substring of the name or email.
///
/// `total` counts every matching user, not just this page.
///
/// GET /api/user-list?current=1&pageSize=10&q=alice
#[openapi(tag = "user")]
#[get(
    "/api/user-list?<current>&<pageSize>&<email>&<name>&<q>",
    format = "application/json"
)]
async fn users(
    state: &State<ApiState>,
    _user: AuthenticatedAdmin,
    current: Option<i64>,
    #[allow(non_snake_case)] pageSize: Option<i64>,
    email: Option<&str>,
    name: Option<&str>,
    q: Option<&str>,
) -> Result<Json<UserList>, status::NotFound<()>> {
    log::debug!("users");
    let (offset, limit) = page(current, pageSize);
    let (total, data) = state
        .get_all_users(non_empty(name), non_empty(email), non_empty(q), None, offset, limit)
        .await
        .ok_or(status::NotFound::<()>(()))?;
    Ok(Json(UserList { msg: "success".to_string(), total: total as u32, data }))
}

/// # Get the List of Groups
///
/// Admin-only. One page of groups ordered by name.
///
/// ## Parameters
///
/// - `current`: page number, from 1 (default 1).
/// - `pageSize`: groups per page (default 10, at most 1000).
/// - `q`: case-insensitive substring of the name.
///
/// `total` counts every matching group, not just this page.
///
/// GET /api/groups?current=1&pageSize=10
#[openapi(tag = "group")]
#[get("/api/groups?<current>&<pageSize>&<q>", format = "application/json")]
async fn groups(
    state: &State<ApiState>,
    _user: AuthenticatedAdmin,
    current: Option<i64>,
    #[allow(non_snake_case)] pageSize: Option<i64>,
    q: Option<&str>,
) -> Result<Json<GroupsResponse>, status::NotFound<()>> {
    log::debug!("groups");
    let (offset, limit) = page(current, pageSize);
    let (total, data) = state
        .get_groups(non_empty(q), offset, limit)
        .await
        .ok_or(status::NotFound::<()>(()))?;
    Ok(Json(GroupsResponse { msg: "success".to_string(), total: total as u32, data }))
}

/// # Get a Group
/// 
/// This function is an API endpoint that allows an authenticated admin to retrieve a group.
/// It is tagged with "group" for OpenAPI documentation.
/// 
/// ## Parameters
/// 
/// - `guid`: The GUID of the group to retrieve.
/// 
/// ## Returns
/// 
/// If successful, this function returns a `Json<Group>` object
/// If the group is not found, this function returns a `status::NotFound` error.
#[openapi(tag = "group")]
#[get("/api/group/<guid>", format = "application/json")]
async fn group_get(
    state: &State<ApiState>,
    _user: AuthenticatedAdmin,
    guid: String,
) -> Result<Json<utils::Group>, status::NotFound<()>> {
    log::debug!("group_get");
    let group = state.get_group(guid.as_str()).await;
    if group.is_none() {
        return Err(status::NotFound::<()>(()));
    }
    Ok(Json(group.unwrap()))
}

/// # Add a Group
///
/// This function is an API endpoint that allows an authenticated admin to add a new group.
/// It is tagged with "group" for OpenAPI documentation..<br>
/// Todo allow to use different team
///
/// ## Parameters
///
/// - `request`: The request data, which includes the details of the group to be added.  <br>
///
/// ## Returns
///
/// If successful, this function returns a `Json<UsersResponse>` object, which includes a success message, the total number of groups, and the list of groups.  <br>
/// If the admin is not authorized, this function returns a `status::Unauthorized` error.  <br>
///
/// ## Errors
///
/// This function will return an error if the admin is not authorized,
/// and 409 when the group was not created (a group with that name exists).
///
/// # Example
///
/// POST /api/group
/// {"name":"new group","password":"string","confirm-password":"string","email":"string","is_admin":false,"group_name":"string"}
#[openapi(tag = "group")]
#[post("/api/group", format = "application/json", data = "<request>")]
async fn group_add(
    state: &State<ApiState>,
    user: AuthenticatedAdmin,
    request: Json<AddGoupRequest>,
) -> Result<Json<UsersResponse>, Status> {
    log::debug!("create_group");

    let request = request.into_inner();
    state
        .create_group(request.name.as_str(), "Default", request.note.as_str()) // Todo allow to use different team
        .await
        .ok_or(Status::Conflict)?;
    state
        .log_console(Some(&user.info.user_id), utils::console_log::TYP_GROUP, utils::console_log::IOP_ADD_GROUP,
            serde_json::json!({ "name": request.name, "note": request.note }))
        .await;
    let response = UsersResponse {
        msg: "success".to_string(),
        total: 1,
        data: "[{}]".to_string(),
    };

    Ok(Json(response))
}

/// # Update a group
///
/// This function is an API endpoint that allows an authenticated admin to update a group.<br>
/// Todo allow to use different team
///
/// ## Parameters
///
/// - `guid`: The request data, which includes the details of the group to be updated.  <br>
///
/// ## Returns
///
/// If successful, this function returns a `Json<UsersResponse>` object, which includes a success message, the total number of groups, and the list of groups.  <br>
#[openapi(tag = "group")]
#[put("/api/group", format = "application/json", data = "<request>")]
async fn group_update(
    state: &State<ApiState>,
    user: AuthenticatedAdmin,
    request: Json<UpdateGoupRequest>,
) -> Result<Json<UsersResponse>, Status> {
    log::debug!("update_group");

    let request = request.into_inner();
    // None: no such group, or another group has the name.
    state
        .update_group(
            request.guid.as_str(),
            request.name.as_str(),
            "Default", // Todo allow to use different team
            request.note.as_str(),
        )
        .await
        .ok_or(Status::Conflict)?;
    state
        .log_console(Some(&user.info.user_id), utils::console_log::TYP_GROUP, utils::console_log::IOP_UPDATE_GROUP,
            serde_json::json!({ "guid": request.guid, "name": request.name, "note": request.note }))
        .await;
    let response = UsersResponse {
        msg: "success".to_string(),
        total: 1,
        data: "[{}]".to_string(),
    };

    Ok(Json(response))
}

/// # Delete a group
/// 
/// This function is an API endpoint that allows an authenticated admin to delete a group.
/// It is tagged with "group" for OpenAPI documentation.
/// 
/// ## Parameters
/// 
/// - `guid`: The GUID of the group to retrieve.
/// 
/// ## Returns
/// 
#[openapi(tag = "group")]
#[delete("/api/group/<guid>", format = "application/json", data = "<request>")]
async fn group_delete(
    state: &State<ApiState>,
    user: AuthenticatedAdmin,
    request: Json<Vec<String>>,
    guid: &str,
) -> Result<(), status::Unauthorized<()>> {
    log::debug!("group_delete");
    let res = state.delete_group(guid).await;
    if res.is_some() {
        state
            .log_console(Some(&user.info.user_id), utils::console_log::TYP_GROUP, utils::console_log::IOP_DELETE_GROUPS,
                serde_json::json!({ "guid": guid }))
            .await;
    }
    Ok(())
}

/// # Get Peers
///
/// One page of the caller's devices ordered by ID, for clients: the devices the caller is logged
/// in on (every role, admins included). The console lists every device with `GET /api/peer-list`.
///
/// ## Parameters
///
/// - `current`: page number, from 1 (default 1).
/// - `pageSize`: devices per page (default 10, at most 1000).
/// - `status`: only devices with this status (`1` = enabled).
/// - `q`: case-insensitive substring of the ID or hostname.
///
/// `total` counts every matching device of the caller, not just this page.
///
/// GET /api/peers?current=1&pageSize=100&status=1
#[openapi(tag = "peer")]
#[allow(non_snake_case)]
#[get("/api/peers?<current>&<pageSize>&<status>&<q>", format = "application/json")]
async fn peers(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    current: Option<i64>,
    pageSize: Option<i64>,
    status: Option<i16>,
    q: Option<&str>,
) -> Result<Json<PeersResponse>, status::NotFound<()>> {
    log::debug!("peers");
    let (offset, limit) = page(current, pageSize);
    let (total, data) = state
        .get_own_peers(&user.info.user_id, non_empty(q), status, offset, limit)
        .await
        .ok_or(status::NotFound::<()>(()))?;
    Ok(Json(PeersResponse { msg: "success".to_string(), total: total as u32, data }))
}

/// # Get the List of Peers
///
/// Admin-only. One page of all devices ordered by ID, for the console.
///
/// ## Parameters
///
/// - `current`: page number, from 1 (default 1).
/// - `pageSize`: devices per page (default 10, at most 1000).
/// - `status`: only devices with this status (`1` = enabled).
/// - `admission`: only devices in this admission state (0 pending, 1 admitted, 2 rejected).
/// - `q`: case-insensitive substring of the ID or hostname.
///
/// `total` counts every matching device, not just this page.
///
/// GET /api/peer-list?current=1&pageSize=10&q=laptop
#[openapi(tag = "peer")]
#[allow(non_snake_case)]
#[get("/api/peer-list?<current>&<pageSize>&<status>&<admission>&<q>&<online>", format = "application/json")]
async fn peer_list(
    state: &State<ApiState>,
    _user: AuthenticatedAdmin,
    current: Option<i64>,
    pageSize: Option<i64>,
    status: Option<i16>,
    admission: Option<i16>,
    q: Option<&str>,
    online: Option<bool>,
) -> Result<Json<PeersResponse>, status::NotFound<()>> {
    log::debug!("peer_list");
    let (offset, limit) = page(current, pageSize);
    let (total, data) = state
        .get_peers(non_empty(q), status, admission, online, offset, limit)
        .await
        .ok_or(status::NotFound::<()>(()))?;
    Ok(Json(PeersResponse { msg: "success".to_string(), total: total as u32, data }))
}

/// # One device
///
/// Admin only. The device page of the console: the list fields, admission times, the user
/// signed in on the device and its policy state. 404 for an unknown ID.
#[openapi(tag = "peer")]
#[get("/api/peers/<id>", format = "application/json")]
async fn peer_detail(state: &State<ApiState>, _user: AuthenticatedAdmin, id: &str) -> Result<Json<utils::PeerDetail>, Status> {
    match state.get_peer_detail(id, same_user_access()).await {
        Some(Some(detail)) => Ok(Json(detail)),
        Some(None) => Err(Status::NotFound),
        None => Err(Status::InternalServerError),
    }
}

/// # List viewer machines
///
/// Admin-only. Machines whose native client logged in through OIDC but never registered with
/// hbbs (IDs in the peer list are left out), most recently seen first. Times are Unix seconds.
///
/// GET /api/viewers?current=1&pageSize=10
#[openapi(tag = "peer")]
#[allow(non_snake_case)]
#[get("/api/viewers?<current>&<pageSize>", format = "application/json")]
async fn viewers(
    state: &State<ApiState>,
    _user: AuthenticatedAdmin,
    current: Option<i64>,
    pageSize: Option<i64>,
) -> Result<Json<utils::ViewerList>, (Status, String)> {
    let (offset, limit) = page(current, pageSize);
    state
        .list_viewer_devices(offset, limit)
        .await
        .map(|(total, data)| Json(utils::ViewerList { total, data }))
        .ok_or((Status::InternalServerError, "cannot read viewers".to_string()))
}

/// # Login Options
///
/// This is called by the client for knowing the Oauth2 provider(s) available
/// You must provide a list of Oauth2 providers in the `oauth2.toml` config file
/// The config file can be overridden by the `OAUTH2_CONFIG_FILE` environment variable
///
/// This function is an API endpoint that is called by the client to get the list of available OAuth2 providers.
/// The list of providers is defined in the `oauth2.toml` config file, which can be overridden by the `OAUTH2_CONFIG_FILE` environment variable.
/// It is tagged with "login" for OpenAPI documentation.
///
/// ## Limitations
///
/// It needs to be completed for mapping the username and email from the OAuth2 provider to the SCTGDesk user.
///
/// ## Parameters
///
/// - none
///
/// ## Returns
///
/// If successful, this function returns a `Json<Vec<String>>` object, which includes the list of available OAuth2 providers.  <br>
/// If the config file is not found or cannot be read, this function returns a `status::Unauthorized` error.  <br>
///
/// ## Errors
///
/// This function will return an error if the config file is not found or cannot be read.
///
/// # Example
///
/// GET /api/login-options
#[openapi(tag = "login")]
#[get("/api/login-options", format = "application/json")]
async fn login_options(
    state: &State<ApiState>,
) -> Result<Json<Vec<String>>, status::Unauthorized<()>> {
    let mut providers: Vec<String> = Vec::new();
    let providers_config = state
        .get_oauth2_config(oauth2::get_providers_config_file().as_str())
        .await;
    if providers_config.is_none() {
        return Err(status::Unauthorized::<()>(()));
    }
    for p in providers_config.unwrap() {
        providers.push(p.op_auth_string);
    }
    Ok(Json(providers))
}

/// OIDC Auth request
///
/// This entrypoint is called by the client for getting the authorization url for the Oauth2 provider he chooses
///
/// For testing you can generate a valid uuid field with the following command: `uuidgen | base64`
/// # OIDC Auth Request
///
/// This function is an API endpoint that is called by the client to get the authorization URL for the chosen OAuth2 provider.
/// It is tagged with "login" for OpenAPI documentation.
///
/// ## Parameters
///
/// - `request`: The request data, which includes the chosen OAuth2 provider and a UUID.  <br> For testing you can generate a valid uuid field with the following command: `uuidgen | base64`
/// - `returnTo`: where the callback sends the one-time result: a loopback `http://127.0.0.1:<port>/`
///   (or `[::1]`) of a native client, or this server's `/ui/login` or `/oidc-callback.html`. Otherwise the code is `RETURN_TO_ERROR`.
/// - `codeChallenge`: the S256 PKCE challenge (43 base64url characters) whose verifier redeems
///   the result at `POST /api/oidc/token`. Otherwise the code is `CODE_CHALLENGE_ERROR`.
///
/// ## Returns
///
/// If successful, this function returns a `Json<OidcAuthUrl>` object, which includes the authorization URL and a session code.  <br>
/// If the UUID is invalid or the OAuth2 provider is not found, this function returns an `OidcAuthUrl` object with an empty URL and an error code.  <br>
///
/// ## Errors
///
/// This function will return an error if the UUID is invalid or the OAuth2 provider is not found.
///
/// # Example
///
/// POST /api/oidc/auth
/// {
///     "op": "github",
///     "uuid": "generated_uuid_base64_encoded",
///     "returnTo": "http://127.0.0.1:48123/",
///     "codeChallenge": "base64url_sha256_of_the_verifier"
/// }
#[openapi(tag = "login")]
#[post("/api/oidc/auth", format = "application/json", data = "<request>")]
async fn oidc_auth(
    state: &State<ApiState>,
    public_url: &State<PublicUrl>,
    request: ExtendedJson<OidcAuthRequest>,
) -> Json<OidcAuthUrl> {
    log::debug!("oidc_auth: {:?}", request);
    let headers = request.headers();
    log::debug!("headers: {:?}", headers);
    let remote = request.remote;
    let request = request.data;

    let uuid_code = Uuid::new_v4().to_string();
    let uuid_decoded = BASE64_STANDARD.decode(request.uuid.clone());
    let Some(uuid_client) = uuid_decoded.ok().and_then(|u| String::from_utf8(u).ok()) else {
        return Json(OidcAuthUrl {
            url: "".to_string(),
            code: "UUID_ERROR".to_string(),
        });
    };
    let host = public_url.0.clone();
    if !is_loopback_return(&request.return_to) && !is_own_login_page(&request.return_to, &host) {
        log::warn!("oidc_auth: rejected returnTo {:?}", request.return_to);
        return Json(OidcAuthUrl { url: "".to_string(), code: "RETURN_TO_ERROR".to_string() });
    }
    if !is_s256_challenge(&request.code_challenge) {
        return Json(OidcAuthUrl { url: "".to_string(), code: "CODE_CHALLENGE_ERROR".to_string() });
    }
    let callback_url = format!("{}/api/oidc/callback", host);
    let providers_config = state
        .get_oauth2_config(oauth2::get_providers_config_file().as_str())
        .await;
    if providers_config.is_none() {
        return Json(OidcAuthUrl {
            url: "".to_string(),
            code: "".to_string(),
        });
    }
    let providers_config = providers_config.unwrap();
    let provider_config = providers_config
        .iter()
        .find(|config| config.op == request.op);

    if provider_config.is_none() {
        return Json(OidcAuthUrl {
            url: "".to_string(),
            code: "".to_string(),
        });
    }
    let provider_config = provider_config.unwrap();
    let Some(provider_trait_object) = oauth2::oauth_provider::provider_for(provider_config.provider) else {
        return Json(OidcAuthUrl {
            url: "".to_string(),
            code: "".to_string(),
        });
    };

    let provider_login = oauth2::pkce::ProviderLogin::new(&uuid_code);
    let redirect_url = provider_trait_object.get_redirect_url(callback_url.as_str(), &provider_login);
    let stored = state
        .insert_oidc_session(
            uuid_code.clone(),
            OidcState {
                id: request.id.clone(),
                uuid: uuid_client,
                code: None,
                auth_token: None,
                redirect_url: Some(redirect_url.clone()),
                callback_url: Some(callback_url),
                provider: Some(provider_trait_object),
                sub: None,
                name: None,
                email: None,
                return_to: request.return_to.clone(),
                code_challenge: request.code_challenge.clone(),
                provider_login: Some(provider_login),
                device_name: request.device_info.name.clone(),
                device_os: request.device_info.os.clone(),
                device_type: request.device_info.r#type.clone(),
                requester_ip: client_ip(&headers, remote, trusted_proxies()),
                ..Default::default()
            },
        )
        .await;
    if stored.is_none() {
        // Without a stored login the callback could never complete it.
        return Json(OidcAuthUrl { url: "".to_string(), code: "LOGIN_STORE_ERROR".to_string() });
    }
    log::debug!("uuid_code: {:?}", uuid_code);

    Json(OidcAuthUrl {
        url: redirect_url.clone(),
        code: uuid_code,
    })
}

/// # OIDC Auth Callback
///
/// This function is an API endpoint that serves as the OAuth2 callback.
/// It exchanges the authorization code for an access token and stores it in the state.
/// It is tagged with "login" for OpenAPI documentation.
///
/// ## Parameters
///
/// - `code`: The authorization code received from the OIDC provider.  
///
/// - `state`: The state parameter received from the OIDC provider. This is the session code.  
///
/// ## Returns
///
/// Redirects to the login's `returnTo` with `result` and `code`, or with `error=login_failed` and `code`
/// when the code exchange fails. An unknown or expired session gets a "Login failed" page.
///
/// # Example
///
/// GET /api/oidc/callback?code=authorization_code&state=session_code
#[get("/api/oidc/callback?<code>&<state>")]
async fn oidc_callback(apistate: &State<ApiState>, code: &str, state: &str) -> OidcCallbackResponse {
    match apistate.oidc_complete_callback(state, code).await {
        Some((return_to, Some(result))) => oidc_return(&return_to, &format!("result={result}&code={state}")),
        Some((return_to, None)) => oidc_return(&return_to, &format!("error=login_failed&code={state}")),
        None => oidc_page("Login failed. Please close this window and try again."),
    }
}

/// The IdP sending the browser back with an error instead of a code (e.g. the user cancelled).
#[get("/api/oidc/callback?<error>&<state>", rank = 2)]
async fn oidc_callback_error(apistate: &State<ApiState>, error: &str, state: &str) -> OidcCallbackResponse {
    match apistate.oidc_fail_callback(state, error).await {
        Some(return_to) => oidc_return(&return_to, &format!("error=login_failed&code={state}")),
        None => oidc_page("Login failed. Please close this window and try again."),
    }
}

/// Sends the browser back to the login's starter.
fn oidc_return(return_to: &str, query: &str) -> OidcCallbackResponse {
    let separator = if return_to.contains('?') { "&" } else { "?" };
    OidcCallbackResponse::Redirect(Redirect::found(format!("{return_to}{separator}{query}")))
}

/// True for a path on this server or an absolute URL on `host` (scheme://authority).
/// The console or web-client login page on this server, as a path or a URL; nothing else may receive a result.
fn is_own_login_page(uri: &str, host: &str) -> bool {
    const PAGES: [&str; 2] = ["/ui/login", "/oidc-callback.html"];
    if uri.starts_with('/') {
        return PAGES.contains(&uri);
    }
    match (url::Url::parse(uri), url::Url::parse(host)) {
        (Ok(u), Ok(h)) => {
            !host.is_empty() && u.origin() == h.origin() && PAGES.contains(&u.path())
                && u.query().is_none() && u.fragment().is_none()
        }
        _ => false,
    }
}

/// A native app's loopback listener (RFC 8252 §7.3): http, an IP loopback literal, an explicit port, path `/`.
fn is_loopback_return(uri: &str) -> bool {
    let Ok(u) = url::Url::parse(uri) else { return false };
    let loopback = matches!(u.host(), Some(url::Host::Ipv4(ip)) if ip.is_loopback())
        || matches!(u.host(), Some(url::Host::Ipv6(ip)) if ip.is_loopback());
    u.scheme() == "http" && loopback && u.port().is_some() && u.path() == "/" && u.query().is_none() && u.fragment().is_none()
}

/// BASE64URL without padding of a SHA-256: 43 characters.
fn is_s256_challenge(c: &str) -> bool {
    c.len() == 43 && c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// `SAME_USER_ACCESS=Y`: a device's owner opens it without its password (design-same-user-access.md).
fn same_user_access() -> bool {
    std::env::var("SAME_USER_ACCESS").is_ok_and(|v| v.eq_ignore_ascii_case("Y"))
}

/// `DEVICE_ADMISSION=Y`: only admitted devices can be controlled (design-device-admission.md).
fn device_admission() -> bool {
    std::env::var("DEVICE_ADMISSION").is_ok_and(|v| v.eq_ignore_ascii_case("Y"))
}

/// Proxies whose X-Forwarded-For is believed; empty trusts none. `None` (an invalid setting) trusts none too.
fn trusted_proxies() -> Option<&'static [ipnetwork::IpNetwork]> {
    static NETS: std::sync::OnceLock<Option<Vec<ipnetwork::IpNetwork>>> = std::sync::OnceLock::new();
    NETS.get_or_init(|| {
        parse_trusted_proxies(&std::env::var("TRUSTED_PROXIES").unwrap_or_default())
            .map_err(|e| log::error!("{e}; trusting no proxy"))
            .ok()
    })
    .as_deref()
}

/// Copies `AUDIT_EXPORT_ENDPOINT`, `AUDIT_EXPORT_HEADERS_DIR` and `AUDIT_EXPORT_TLS_DIR` (set by the
/// chart) into the figment keys the server reads, so tests can set them per server.
pub fn merge_audit_export_env(mut figment: Figment) -> Figment {
    for (key, var) in [
        ("audit_export_endpoint", "AUDIT_EXPORT_ENDPOINT"),
        ("audit_export_headers_dir", "AUDIT_EXPORT_HEADERS_DIR"),
        ("audit_export_tls_dir", "AUDIT_EXPORT_TLS_DIR"),
    ] {
        if let Some(v) = env::var(var).ok().filter(|v| !v.trim().is_empty()) {
            figment = figment.merge((key, v));
        }
    }
    figment
}

/// Comma-separated CIDRs; an entry that does not parse is an error naming it.
pub fn parse_trusted_proxies(value: &str) -> Result<Vec<ipnetwork::IpNetwork>, String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .map(|c| c.parse().map_err(|e| format!("invalid TRUSTED_PROXIES entry {c:?}: {e}")))
        .collect()
}

fn client_ip(
    headers: &std::collections::HashMap<String, String>,
    remote: Option<std::net::SocketAddr>,
    trusted: Option<&[ipnetwork::IpNetwork]>,
) -> Option<String> {
    let peer = remote.map(|r| r.ip().to_canonical());
    let Some(trusted) = trusted else {
        return peer.map(|ip| ip.to_string());
    };
    let is_trusted = |ip: std::net::IpAddr| trusted.iter().any(|n| n.contains(ip));
    if peer.is_some_and(is_trusted) {
        let parse = |v: &str| v.trim().parse::<std::net::IpAddr>().ok();
        // Proxies append; the last entry not added by a trusted proxy is the client.
        if let Some(chain) = headers.get("x-forwarded-for") {
            let mut last_trusted = None;
            for entry in chain.split(',').rev() {
                // Entries left of an unparsable hop were not written by a proxy we can vouch for.
                let Some(ip) = parse(entry) else { break };
                if !is_trusted(ip) {
                    return Some(ip.to_string());
                }
                last_trusted = Some(ip);
            }
            if let Some(ip) = last_trusted {
                return Some(ip.to_string());
            }
        }
    }
    peer.map(|ip| ip.to_string())
}

fn oidc_page(message: &str) -> OidcCallbackResponse {
    OidcCallbackResponse::Html(rocket::response::content::RawHtml(format!(
        r#"<!DOCTYPE html>
<html><head><title>RustDesk Login</title></head>
<body>
<p id="msg">{message}</p>
<script>
try {{ window.close(); }} catch(e) {{}}
</script>
</body></html>"#
    )))
}

#[derive(Responder)]
enum OidcCallbackResponse {
    Redirect(Redirect),
    Html(rocket::response::content::RawHtml<String>),
}

/// # OIDC Token
///
/// Redeems the one-time result of a finished login with the starter's PKCE verifier.
/// Unknown, expired or reused results, a wrong verifier or another `id`/`uuid` answer 400.
///
/// POST /api/oidc/token {"result": "...", "codeVerifier": "...", "id": "...", "uuid": "..."}
#[openapi(tag = "login")]
#[post("/api/oidc/token", format = "application/json", data = "<request>")]
async fn oidc_token(
    state: &State<ApiState>,
    webhook: &State<WebhookState>,
    request: Json<utils::OidcTokenRequest>,
) -> Result<Json<OidcResponse>, status::Custom<Json<serde_json::Value>>> {
    let Some((token, username, userinfo, signed_by_device)) = state.oidc_redeem(&request).await else {
        return Err(status::Custom(Status::BadRequest, Json(serde_json::json!({ "error": "Login failed" }))));
    };
    if signed_by_device {
        spawn_admission_check(state, webhook, &request.id);
    }
    Ok(Json(OidcResponse {
        access_token: token.to_base64(),
        type_field: "access_token".to_string(),
        tfa_type: "".to_string(),
        secret: "".to_string(),
        user: OidcUser {
            name: username,
            email: "".to_string(),
            note: "".to_string(),
            status: OidcUserStatus::Normal.into(),
            info: OidcUserInfo {
                email_verification: false,
                email_alarm_notification: false,
                login_device_whitelist: Vec::<String>::new(),
                other: HashMap::<String, String>::new(),
            },
            is_admin: userinfo.admin,
            third_auth_type: "Oauth2".to_string(),
        },
    }))
}

/// # Get Personal Address Book
///
/// This function is an API endpoint that retrieves the personal address book of the authenticated user.
/// It is tagged with "address book" for OpenAPI documentation.
///
/// ## Parameters
///
/// - none
///
/// ## Returns
///
/// If successful, this function returns a `Json<AbPersonal>` object.  <br>
/// If the user is not authorized to access their personal address book, this function returns a `status::Unauthorized` error.  <br>
///
/// ## Errors
///
/// This function will return an error if the user is not authorized to access their personal address book.
///
/// # Example
///
/// POST /api/ab/personal
#[openapi(tag = "address book")]
#[post("/api/ab/personal")]
async fn ab_personal(
    state: &State<ApiState>,
    user: AuthenticatedUser,
) -> Result<Json<AbPersonal>, status::Unauthorized<()>> {
    let guid = state.get_ab_personal_guid(user.info.user_id.clone()).await;
    if guid.is_none() {
        return Err(status::Unauthorized::<()>(()));
    }
    let guid = guid.unwrap();
    log::debug!("user: {:?} ab_personal: {:?}", user.info.user_id, guid);
    let ab_personal = AbPersonal {
        guid: guid,
        error: None,
    };
    Ok(Json(ab_personal))
}

/// Require share rule `min` or higher (1 read, 2 read/write, 3 full control)
/// on address book `ab`. Denials are 403, not 401: clients log out on 401.
async fn require_ab_rule(
    state: &ApiState,
    user: &AuthenticatedUser,
    ab: &str,
    min: u32,
) -> Result<(), Status> {
    if state.get_ab_rule_for_user(ab, &user.info.user_id).await >= min {
        Ok(())
    } else {
        Err(Status::Forbidden)
    }
}

/// # Get the Tags
///
/// This function is an API endpoint that retrieves all tags from an address book.
/// It is tagged with "address book" for OpenAPI documentation.
///
/// ## Parameters
///
/// - `ab`: The identifier of the address book.  
///
/// ## Returns
///
/// If successful, this function returns a JSON array of `AbTag` objects.  <br>
/// If the address book does not exist or the user is not authorized to access it, this function returns a `status::NotFound` error.  <br>
///
/// ## Errors
///
/// This function will return an error if the address book does not exist or the user is not authorized to access it.
///
/// # Example
///
/// POST /api/ab/tags/018fab24-0ae5-731c-be23-88aa4518ea26
#[openapi(tag = "address book")]
#[post("/api/ab/tags/<ab>")]
async fn ab_tags(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    ab: &str,
) -> Result<Json<Vec<AbTag>>, Status> {
    require_ab_rule(state, &user, ab, 1).await?;
    let ab_tags = state.get_ab_tags(ab).await;
    if ab_tags.is_none() {
        return Err(Status::NotFound);
    }
    let ab_tags = ab_tags.unwrap();
    Ok(Json(ab_tags))
}

/// # Add a Tag
///
/// This function is an API endpoint that adds a new tag to an address book.
/// It is tagged with "address book" for OpenAPI documentation.
///
/// ## Parameters
///
/// - `ab`: The identifier of the address book.  
///
/// - `request`: A JSON object containing the new tag to be added.  
///
/// ## Returns
///
/// If successful, this function returns an `ActionResponse::Empty` object.  <br>
/// If the tag already exists or the user is not authorized to add it, this function returns a `status::Unauthorized` error.  <br>
///
/// ## Errors
///
/// This function will return an error if the tag already exists or the user is not authorized to add it.
///
/// # Example
///
/// POST /api/ab/tag/add/018fab24-0ae5-731c-be23-88aa4518ea26
/// Content-Type: application/json
///
/// {"name": "tag1", "color": "#FF0000"}
#[openapi(tag = "address book")]
#[post(
    "/api/ab/tag/add/<ab>",
    format = "application/json",
    data = "<request>"
)]
async fn ab_tag_add(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    ab: &str,
    request: Json<AbTag>,
) -> Result<ActionResponse, Status> {
    require_ab_rule(state, &user, ab, 2).await?;
    let ab_tag = request.0;
    log::debug!("ab_tag_add: {:?}", ab_tag);
    state.add_ab_tag(ab, ab_tag).await;
    Ok(ActionResponse::Empty)
}

/// # Update a Tag
///
/// This function is an API endpoint that updates a tag in an address book.
/// It is tagged with "address book" for OpenAPI documentation.
///
/// ## Parameters
///
/// - `ab`: The identifier of the address book.  
///
/// - `request`: A JSON object containing the updated tag.  
///
/// ## Returns
///
/// If successful, this function returns an `ActionResponse::Empty` object.  <br>
/// If the tag does not exist or the user is not authorized to update it, this function returns a `status::Unauthorized` error.  <br>
///
/// ## Errors
///
/// This function will return an error if the tag does not exist or the user is not authorized to update it.
///
/// # Example
///
/// PUT /api/ab/tag/update/018fab24-0ae5-731c-be23-88aa4518ea26
/// Content-Type: application/json
///
/// {"name": "tag1", "color": "#FF0000"}
#[openapi(tag = "address book")]
#[put(
    "/api/ab/tag/update/<ab>",
    format = "application/json",
    data = "<request>"
)]
async fn ab_tag_update(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    ab: &str,
    request: Json<AbTag>,
) -> Result<ActionResponse, Status> {
    require_ab_rule(state, &user, ab, 2).await?;
    let ab_tag = request.0;
    log::debug!("ab_tag_update: {:?}", ab_tag);
    state.add_ab_tag(ab, ab_tag).await;
    Ok(ActionResponse::Empty)
}

/// # Rename a Tag
///
/// This function is an API endpoint that renames a tag in an address book.
/// It is tagged with "address book" for OpenAPI documentation.
///
/// ## Parameters
///
/// - `ab`: The identifier of the address book.
///
/// - `request`: A JSON object containing the old and new names of the tag.
///
/// ## Returns
///
/// If successful, this function returns an `ActionResponse::Empty` object.  <br>
/// If the tag does not exist or the user is not authorized to access it, this function returns a `status::Unauthorized` error.  <br>
///
/// ## Errors
///
/// This function will return an error if the tag does not exist or the user is not authorized to access it.
///
/// # Example
///
/// PUT /api/ab/tag/rename/018fab24-0ae5-731c-be23-88aa4518ea26
/// Content-Type: application/json
///
/// {"old": "tag1", "new": "tag2"}
#[openapi(tag = "address book")]
#[put(
    "/api/ab/tag/rename/<ab>",
    format = "application/json",
    data = "<request>"
)]
async fn ab_tag_rename(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    ab: &str,
    request: Json<AbTagRenameRequest>,
) -> Result<ActionResponse, Status> {
    require_ab_rule(state, &user, ab, 2).await?;
    let ab_tag_old_name = request.0.old;
    let ab_tag_new_name = request.0.new;

    let ab_tag_old = state.get_ab_tag(ab, ab_tag_old_name.as_str()).await;
    if ab_tag_old.is_none() {
        return Err(Status::Unauthorized);
    }
    let mut ab_tag_new = ab_tag_old.unwrap();
    ab_tag_new.name = ab_tag_new_name;
    state
        .rename_ab_tag(ab, ab_tag_old_name.as_str(), ab_tag_new)
        .await;
    Ok(ActionResponse::Empty)
}

/// # Delete a Tag
///
/// This function is an API endpoint that deletes a tag from an address book.
/// It is tagged with "address book" for OpenAPI documentation.
///
/// ## Parameters
///
/// - `ab`: The identifier of the address book.  
///
/// - `request`: A JSON object containing an array of tag names to be deleted.  
///
/// ## Returns
///
/// If successful, this function returns an `ActionResponse::Empty` object.  <br>
/// If the request is empty or the user is not authorized to access it, this function returns a `status::Unauthorized` error.  <br>
///
/// ## Errors
///
/// This function will return an error if the request is empty or the user is not authorized to access it.
///
/// # Example
///
/// DELETE /api/ab/tag/018fab24-0ae5-731c-be23-88aa4518ea26
/// Content-Type: application/json
///
/// ["tag1", "tag2"]
#[openapi(tag = "address book")]
#[delete("/api/ab/tag/<ab>", format = "application/json", data = "<request>")]
async fn ab_tag_delete(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    ab: &str,
    request: Json<Vec<String>>,
) -> Result<ActionResponse, Status> {
    require_ab_rule(state, &user, ab, 2).await?;
    if request.0.is_empty() {
        return Err(Status::Unauthorized);
    }
    let tags_to_delete = request.0;
    state.delete_ab_tags(ab, tags_to_delete).await;
    Ok(ActionResponse::Empty)
}

/// # Get Shared Profiles
///
/// This function is an API endpoint that retrieves the shared profiles from an address book.
/// It is tagged with "address book" for OpenAPI documentation.
///
/// ## Parameters
///
/// - none
///
/// ## Returns
///
/// If successful, this function returns a `Json<AbSharedProfilesResponse>` object containing the shared profiles in the address book.  <br>
/// rule: 1: read, 2: write, 3: full control  <br>
/// If the address book does not exist or the user is not authorized to access it, this function returns a `status::Unauthorized` error.  <br>
///
/// ## Errors
///
/// This function will return an error if the address book does not exist or the user is not authorized to access it.
///
/// # Example
///
/// {"data":[{"guid":"018fab24-0ae5-731c-be23-88aa4518ea26","name":"shared profile","owner":"admin","rule":3}],"total":2}
#[openapi(tag = "address book")]
#[post("/api/ab/shared/profiles")]
async fn ab_shared(
    state: &State<ApiState>,
    user: AuthenticatedUser,
) -> Result<Json<AbSharedProfilesResponse>, status::Unauthorized<()>> {
    let shared_address_books = state.get_shared_address_books(user.info.user_id).await;
    let mut ab_shared_profiles = AbSharedProfilesResponse::default();
    for ab in shared_address_books.expect("shared_address_books is None") {
        let address_book = AbProfile {
            guid: ab.ab,
            name: ab.name.unwrap_or("".to_string()),
            owner: guid_into_uuid(ab.owner.expect("Invalid owner")).expect("Invalid GUID"),
            rule: ab.rule.unwrap_or(0),
            ..Default::default()
        };
        ab_shared_profiles.data.push(address_book);
    }
    ab_shared_profiles.total = ab_shared_profiles.data.len() as u32;
    Ok(Json(ab_shared_profiles))
}

/// # Settings
///
/// This function is an API endpoint that retrieves the settings for an address book.<br>
/// TODO: Implement the settings for an address book.
#[openapi(tag = "address book")]
#[post("/api/ab/settings")]
async fn ab_settings(
    _state: &State<ApiState>,
    _user: AuthenticatedUser,
) -> Result<Json<AbSettingsResponse>, status::Unauthorized<()>> {
    let ab_settings = AbSettingsResponse {
        error: None,
        max_peer_one_ab: std::u32::MAX,
    };
    Ok(Json(ab_settings))
}

/// # List peers
///
/// This function is an API endpoint that lists the peers in an address book.
/// It is tagged with "address book" for OpenAPI documentation.
///
/// ## Parameters
///
/// - `current`: The current page number for pagination. This parameter is currently unused.
///
/// - `pageSize`: The number of items per page for pagination. This parameter is currently unused.
///
/// - `ab`: The identifier of the address book.
///
/// ## Returns
///
/// If successful, this function returns a `Json<AbPeersResponse>` object containing the peers in the address book.  <br>
/// If the address book does not exist or the user is not authorized to access it, this function returns a `status::Unauthorized` error.  <br>
///
/// ## Errors
///
/// This function will return an error if the address book does not exist or the user is not authorized to access it.
///
#[openapi(tag = "address book")]
#[post("/api/ab/peers?<current>&<pageSize>&<ab>")]
async fn ab_peers(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    #[allow(unused_variables)] current: u32,
    #[allow(non_snake_case, unused_variables)] pageSize: u32,
    ab: &str,
) -> Result<Json<AbPeersResponse>, Status> {
    require_ab_rule(state, &user, ab, 1).await?;
    let ab_peers = state.get_ab_peers(ab).await;
    if ab_peers.is_none() {
        return Err(Status::Unauthorized);
    }
    let ab_peers = ab_peers.unwrap();
    let ab_peer_response = AbPeersResponse {
        error: None,
        total: ab_peers.len() as u32,
        data: ab_peers,
    };
    Ok(Json(ab_peer_response))
}

/// # Add peer
///
/// This function is an API endpoint that adds a peer to an address book.
///
/// ## Parameters
///
/// - `ab`: The identifier of the address book.
///
/// - `request`: A JSON object containing the new peer information.
///
/// ## Returns
///
/// If successful, this function returns an `ActionResponse::Empty` object.
#[openapi(tag = "address book")]
#[post(
    "/api/ab/peer/add/<ab>",
    format = "application/json",
    data = "<request>"
)]
async fn ab_peer_add(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    request: Json<AbPeer>,
    ab: &str,
) -> Result<ActionResponse, Status> {
    require_ab_rule(state, &user, ab, 2).await?;
    let ab_peer = request.0;
    state.add_ab_peer(ab, ab_peer).await;
    Ok(ActionResponse::Empty)
}

/// # Update peer
///
/// This function is an API endpoint that updates a peer in an address book.
///
/// ## Parameters
///
/// - `ab`: The identifier of the address book.
///
/// - `request`: A JSON object containing the updated peer information.
///
/// ## Returns
///
/// If successful, this function returns an `ActionResponse::Empty` object.
#[openapi(tag = "address book")]
#[put(
    "/api/ab/peer/update/<ab>",
    format = "application/json",
    data = "<request>"
)]
async fn ab_peer_update(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    request: Json<AbPeer>,
    ab: &str,
) -> Result<ActionResponse, Status> {
    require_ab_rule(state, &user, ab, 2).await?;
    let mut ab_peer = request.0;
    let old_ab_peer = state.get_ab_peer(ab, ab_peer.id.as_str()).await;
    if old_ab_peer.is_none() {
        return Err(Status::Unauthorized);
    }
    let old_ab_peer = old_ab_peer.unwrap();
    ab_peer.hash = ab_peer.hash.or(old_ab_peer.hash);
    ab_peer.password = ab_peer.password.or(old_ab_peer.password);
    ab_peer.username = ab_peer.username.or(old_ab_peer.username);
    ab_peer.hostname = ab_peer.hostname.or(old_ab_peer.hostname);
    ab_peer.platform = ab_peer.platform.or(old_ab_peer.platform);
    ab_peer.alias = ab_peer.alias.or(old_ab_peer.alias);
    ab_peer.tags = ab_peer.tags.or(old_ab_peer.tags);
    ab_peer.force_always_relay = ab_peer
        .force_always_relay
        .or(old_ab_peer.force_always_relay);
    ab_peer.rdp_port = ab_peer.rdp_port.or(old_ab_peer.rdp_port);
    ab_peer.rdp_username = ab_peer.rdp_username.or(old_ab_peer.rdp_username);
    ab_peer.login_name = ab_peer.login_name.or(old_ab_peer.login_name);
    ab_peer.same_server = ab_peer.same_server.or(old_ab_peer.same_server);
    state.add_ab_peer(ab, ab_peer).await;
    Ok(ActionResponse::Empty)
}

/// # Delete peer
///
/// This function is an API endpoint that deletes a peer from an address book.
///
/// ## Parameters
///
/// - `ab`: The identifier of the address book.
///
/// - `request`: A JSON object containing an array of peer IDs to be deleted.
///
/// ## Returns
///
/// If successful, this function returns an `ActionResponse::Empty` object.
#[openapi(tag = "address book")]
#[delete("/api/ab/peer/<ab>", format = "application/json", data = "<request>")]
async fn ab_peer_delete(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    ab: &str,
    request: Json<Vec<String>>,
) -> Result<ActionResponse, Status> {
    require_ab_rule(state, &user, ab, 2).await?;
    if request.0.is_empty() {
        return Err(Status::Unauthorized);
    }
    let peers_to_delete = request.0;
    state.delete_ab_peer(ab, peers_to_delete).await;
    Ok(ActionResponse::Empty)
}

fn strategy_with_keys(summary: utils::StrategySummary, options: std::collections::BTreeMap<String, String>) -> Strategy {
    Strategy {
        guid: summary.guid,
        name: summary.name,
        modified_at: summary.modified_at,
        options,
        keys: utils::policy::key_info(),
    }
}

async fn load_strategy(state: &ApiState, guid: &str) -> Result<Json<Strategy>, (Status, String)> {
    let (summary, options) = state
        .get_strategy(guid)
        .await
        .ok_or((Status::NotFound, format!("no strategy {guid}")))?;
    Ok(Json(strategy_with_keys(summary, utils::policy::allowed_options(options))))
}

/// # List strategies
///
/// Pro-compatible (`strategies.py list`). Only the "Default" strategy exists: it is the
/// policy every device receives.
#[openapi(tag = "strategy")]
#[get("/api/strategies", format = "application/json")]
async fn strategies(
    state: &State<ApiState>,
    _user: AuthenticatedAdmin,
) -> Result<Json<Vec<StrategySummary>>, (Status, String)> {
    state
        .list_strategies()
        .await
        .map(Json)
        .ok_or((Status::InternalServerError, "cannot read strategies".to_string()))
}

/// # Get a strategy
///
/// Pro-compatible (`strategies.py view`). `options` holds the managed settings (a missing key is
/// not managed); `keys` lists every setting a policy may manage.
#[openapi(tag = "strategy")]
#[get("/api/strategies/<guid>", format = "application/json")]
async fn strategy_get(
    state: &State<ApiState>,
    _user: AuthenticatedAdmin,
    guid: &str,
) -> Result<Json<Strategy>, (Status, String)> {
    load_strategy(state, guid).await
}

/// # Update a strategy's options
///
/// Not in Pro's published API. Replaces the managed settings; devices receive them on
/// their next heartbeat. 400 names the first invalid setting or empty value; nothing is saved then.
#[openapi(tag = "strategy")]
#[put("/api/strategies/<guid>", format = "application/json", data = "<request>")]
async fn strategy_update(
    state: &State<ApiState>,
    user: AuthenticatedAdmin,
    guid: &str,
    request: Json<UpdateStrategyRequest>,
) -> Result<Json<Strategy>, (Status, String)> {
    let options = request.into_inner().options;
    utils::policy::validate_options(&options).map_err(|e| (Status::BadRequest, e))?;
    state
        .set_strategy_options(guid, &options)
        .await
        .ok_or((Status::NotFound, format!("no strategy {guid}")))?;
    state
        .log_console(Some(&user.info.user_id), utils::console_log::TYP_POLICY, utils::console_log::IOP_UPDATE_POLICY,
            serde_json::json!({ "guid": guid, "options": options }))
        .await;
    log::info!("{} set strategy {guid} options: {:?}", user.username, options);
    load_strategy(state, guid).await
}

/// # Re-push a strategy
///
/// Not in Pro's published API. Every device receives the strategy again on its next
/// heartbeat, which reverts local changes to managed settings.
// no body, so no format: Rocket 0.5 404s a POST with a format guard and no Content-Type
#[openapi(tag = "strategy")]
#[post("/api/strategies/<guid>/repush")]
async fn strategy_repush(
    state: &State<ApiState>,
    user: AuthenticatedAdmin,
    guid: &str,
) -> Result<Json<Strategy>, (Status, String)> {
    state
        .bump_strategy(guid)
        .await
        .ok_or((Status::NotFound, format!("no strategy {guid}")))?;
    state
        .log_console(Some(&user.info.user_id), utils::console_log::TYP_POLICY, utils::console_log::IOP_REPUSH_POLICY,
            serde_json::json!({ "guid": guid }))
        .await;
    log::info!("{} re-pushed strategy {guid}", user.username);
    load_strategy(state, guid).await
}

/// # Add user
///
/// This function is an API endpoint that adds a new user.
///
/// ## Parameters
///
/// - `request`: A JSON object containing the new user information.
///
/// ## Returns
///
/// If successful, this function returns a `Json<UsersResponse>` object containing the updated user information.
#[openapi(tag = "user")]
#[post("/api/user", format = "application/json", data = "<request>")]
async fn user_add(
    state: &State<ApiState>,
    user: AuthenticatedAdmin,
    request: Json<AddUserRequest>,
) -> Result<Json<UsersResponse>, status::Unauthorized<()>> {
    log::debug!("create_user");

    let user_parameters = request.0;
    let info = serde_json::json!({
        "name": user_parameters.name,
        "email": user_parameters.email,
        "is_admin": user_parameters.is_admin,
        "group_name": user_parameters.group_name,
    });
    let res = state.add_user(user_parameters).await;
    if res.is_none() {
        return Err(status::Unauthorized::<()>(()));
    }
    state
        .log_console(Some(&user.info.user_id), utils::console_log::TYP_USER, utils::console_log::IOP_ADD_USER, info)
        .await;
    let response = UsersResponse {
        msg: "success".to_string(),
        total: 1,
        data: "[{}]".to_string(),
    };

    Ok(Json(response))
}

/// # Delete user
/// 
/// This function is an API endpoint that deletes a user.
/// 
/// ## Parameters
/// 
/// - `request`: A JSON object containing the list of users to delete.
/// 
/// ## Returns
/// 
/// If successful, this function returns a `Json<UsersResponse>` object containing the number of users deleted.
#[openapi(tag = "user")]
#[delete("/api/user", format = "application/json", data = "<request>")]
async fn user_delete(
    state: &State<ApiState>,
    user: AuthenticatedAdmin,
    request: Json<DeleteUserRequest>,
) -> Result<Json<UsersResponse>, status::Unauthorized<()>> {
    log::debug!("create_user");

    let delete_users = request.0;

    let refs = state.user_refs(&delete_users.rows).await;
    let mut count = 0;
    let mut deleted = Vec::new();
    for uuid in delete_users.rows {
        let res = state.user_delete(uuid.as_str()).await;
        if res.is_some() {
            count += 1;
            deleted.push(uuid);
        }
    }
    if !deleted.is_empty() {
        state
            .log_console(Some(&user.info.user_id), utils::console_log::TYP_USER, utils::console_log::IOP_DELETE_USER,
                serde_json::json!({ "users": refs.into_iter().filter(|r| deleted.iter().any(|d| r["guid"] == *d)).collect::<Vec<_>>() }))
            .await;
    }
    let response = UsersResponse {
        msg: "success".to_string(),
        total: count,
        data: "[{}]".to_string(),
    };

    Ok(Json(response))
}

/// # Enable users
///
/// This function is an API endpoint that enables or disables users.
///
/// ## Parameters
///
/// - `request`: A JSON object containing the list of users to enable or disable.
///
/// ## Returns
///
/// If successful, this function returns a `Json<UsersResponse>` object containing the updated user information.
#[openapi(tag = "user")]
#[post("/api/enable-users", format = "application/json", data = "<request>")]
async fn user_enable(
    state: &State<ApiState>,
    user: AuthenticatedAdmin,
    request: Json<EnableUserRequest>,
) -> Result<Json<UsersResponse>, status::Unauthorized<()>> {
    log::debug!("create_user");

    let enable_users = request.0;

    let mut count = 0;
    let mut changed = Vec::new();
    for uuid in enable_users.rows {
        let res = state
            .user_change_status(uuid.as_str(), enable_users.disable)
            .await;
        if res.is_some() {
            count += 1;
            changed.push(uuid);
        }
    }
    if !changed.is_empty() {
        let iop = if enable_users.disable {
            utils::console_log::IOP_DISABLE_USERS
        } else {
            utils::console_log::IOP_ENABLE_USERS
        };
        state
            .log_console(Some(&user.info.user_id), utils::console_log::TYP_USER, iop,
                serde_json::json!({ "users": state.user_refs(&changed).await }))
            .await;
    }
    let response = UsersResponse {
        msg: "success".to_string(),
        total: count,
        data: "[{}]".to_string(),
    };

    Ok(Json(response))
}

/// # Update user
///
/// This function is an API endpoint that updates a user.<br>
/// Normal user can only update themselves, admin can update any user.<br>
///
/// ## Parameters
///
/// - `request`: A JSON object containing the updated user information.
///
/// ## Returns
///
/// If successful, this function returns a `Json<UsersResponse>` object containing the updated user information.
#[openapi(tag = "user")]
#[put("/api/user", format = "application/json", data = "<request>")]
async fn user_update(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    request: Json<UpdateUserRequest>,
) -> Result<Json<UsersResponse>, status::Unauthorized<()>> {
    log::debug!("update_user");
    let mut guid = uuid_into_guid(request.0.uuid.as_str());
    if guid.is_none() {
        guid = Some(user.info.user_id.clone());
    }

    let guid = guid.unwrap();
    let is_admin = state
        .is_current_user_admin(&user.info)
        .await
        .unwrap_or(false);

    if !is_admin && user.info.user_id != guid {
        return Err(status::Unauthorized::<()>(()));
    }
    let mut user_update = request.0;
    if !is_admin {
        // A non-admin may edit only their own profile fields, never the
        // fields that control identity or privileges. The email names the
        // user to `rustdesk-api admin promote`, so it comes from the IdP only.
        user_update.email = None;
        user_update.name = None;
        user_update.is_admin = None;
        user_update.group_name = None;
        user_update.status = None;
    }
    let mut info = serde_json::to_value(&user_update).unwrap_or_default();
    let changes = info.as_object().is_some_and(|o| o.len() > 1);
    let target = utils::guid_into_uuid(guid.clone()).unwrap_or_default();
    let res = state.user_update(guid, user_update).await;
    let response = UsersResponse {
        msg: "success".to_string(),
        total: res.is_some() as u32,
        data: "[{}]".to_string(),
    };
    if let Some(user) = state.user_refs(&[target]).await.pop() {
        info["user"] = user;
    }
    if res.is_some() && changes {
        state
            .log_console(Some(&user.info.user_id), utils::console_log::TYP_USER, utils::console_log::IOP_UPDATE_USER, info)
            .await;
    }
    Ok(Json(response))
}

/// # Get Users for client
///
/// The caller's own entry in the user list, for clients (every role, admins included). The
/// console lists every user with `GET /api/user-list`.
///
/// ## Parameters
///
/// - `current`: page number, from 1 (default 1).
/// - `pageSize`: users per page (default 10, at most 1000).
/// - `status`: only users with this status (`1` = enabled).
///
/// `total` is 1, or 0 when `status` does not match the caller.
///
/// GET /api/users?current=1&pageSize=100&status=1
#[openapi(tag = "user")]
#[get("/api/users?<current>&<pageSize>&<status>", format = "application/json")]
async fn users_client(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    current: Option<i64>,
    #[allow(non_snake_case)] pageSize: Option<i64>,
    status: Option<i16>,
) -> Result<Json<UserList>, status::NotFound<()>> {
    log::debug!("users");
    let (offset, limit) = page(current, pageSize);
    let (total, data) = state
        .get_own_user(&user.info.user_id, status, offset, limit)
        .await
        .ok_or(status::NotFound::<()>(()))?;
    Ok(Json(UserList { msg: "success".to_string(), total: total as u32, data }))
}

/// # Retrieve the server version
///
/// Admin only: the console footer shows it after sign-in; nobody else needs it.
///
/// ## Returns
///
/// If successful, this function returns a `Json<SoftwareVersionResponse>` object containing the version of the server.
#[openapi(tag = "software")]
#[get("/api/software/version/server", format = "application/json")]
async fn software_version(_user: AuthenticatedAdmin) -> Json<SoftwareVersionResponse> {
    log::debug!("software_version");
    // MAIN_PKG_VERSION is an optional runtime override; nothing sets it by
    // default, so fall back to this crate's version instead of panicking.
    let version = env::var("MAIN_PKG_VERSION").unwrap_or(env!("CARGO_PKG_VERSION").to_string());
    let response = SoftwareVersionResponse {
        server: Some(version),
        client: None,
    };
    Json(response)
}

/// # List the rules
///
/// This function is an API endpoint that lists the rules attached to a shared address book.
/// It is tagged with "address book" for OpenAPI documentation.
///
/// ## Parameters
///
/// - `current`: The current page number for pagination. This parameter is currently unused.
///
/// - `pageSize`: The number of items per page for pagination. This parameter is currently unused.
///
/// - `ab`: The identifier of the shared address book.
///
/// ## Returns
///
/// If successful, this function returns a `Json<AbRulesResponse>` object containing the rules for the address book.  <br>
/// If the address book does not exist or the user is not authorized to access it, this function returns a `status::Unauthorized` error.  <br>
///
/// ## Errors
///
/// This function will return an error if the address book does not exist or the user is not authorized to access it.
///
#[openapi(tag = "address book")]
#[get("/api/ab/rules?<current>&<pageSize>&<ab>", format = "application/json")]
async fn ab_rules(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    current: u32,
    #[allow(unused_variables)] pageSize: u32,
    ab: &str,
) -> Result<Json<AbRulesResponse>, Status> {
    require_ab_rule(state, &user, ab, 3).await?;
    let current = if current < 1 { 0 } else { current - 1 };
    let rules = state.get_ab_rules(current, pageSize, ab).await;
    if rules.is_none() {
        return Err(Status::Unauthorized);
    }
    let rules = rules.unwrap();
    let response = AbRulesResponse {
        msg: "success".to_string(),
        total: rules.len() as u32,
        data: rules,
    };
    Ok(Json(response))
}

/// # Add a Rule
///
/// This function is an API endpoint that adds a new rule to a shared address book.
/// It is tagged with "address book" for OpenAPI documentation.
///
/// ## Parameters
///
/// - `request`: The request containing the details of the rule to be added.
///
/// ## Returns
///
/// If successful, this function returns an `ActionResponse::Empty` indicating that the rule was successfully added. <br>
#[openapi(tag = "address book")]
#[post("/api/ab/rule", format = "application/json", data = "<request>")]
async fn ab_rule_add(
    state: &State<ApiState>,
    user: AuthenticatedAdmin,
    request: Json<AbRuleAddRequest>,
) -> Result<ActionResponse, status::Unauthorized<()>> {
    let rule = AbRule {
        guid: request.0.guid,
        user: request.0.user,
        group: request.0.group,
        rule: request.0.rule,
    };
    let info = serde_json::json!({ "ab": rule.guid, "user": rule.user, "group": rule.group, "rule": rule.rule });
    let res = state.add_ab_rule(rule).await;
    if res.is_some() {
        state
            .log_console(Some(&user.info.user_id), utils::console_log::TYP_ADDRESS_BOOK, utils::console_log::IOP_ADD_AB_PERMISSION, info)
            .await;
    }
    Ok(ActionResponse::Empty)
}

/// # Delete a Rule
///
/// This function is an API endpoint that deletes a rule from a shared address book.
/// It is tagged with "address book" for OpenAPI documentation.
///
/// ## Parameters
///
/// - `request`: The request containing the GUID of the rule to be deleted.
///
/// ## Returns
///
/// If successful, this function returns an `ActionResponse::Empty` indicating that the rule was successfully deleted. <br>
#[openapi(tag = "address book")]
#[delete("/api/ab/rule", format = "application/json", data = "<request>")]
async fn ab_rule_delete(
    state: &State<ApiState>,
    user: AuthenticatedAdmin,
    request: Json<AbRuleDeleteRequest>,
) -> Result<ActionResponse, status::Unauthorized<()>> {
    let rule = request.0.guid;
    let res = state.delete_ab_rule(rule.as_str()).await;
    if res.is_some() {
        state
            .log_console(Some(&user.info.user_id), utils::console_log::TYP_ADDRESS_BOOK, utils::console_log::IOP_DELETE_AB_PERMISSION,
                serde_json::json!({ "rule": rule }))
            .await;
    }
    Ok(ActionResponse::Empty)
}

/// # Add shared profile
///
/// This function is an API endpoint that adds a shared profile to an address book.
/// It is tagged with "address book" for OpenAPI documentation.
/// 
/// ## Parameters
/// 
/// - `request`: A JSON object containing the shared profile to be added.
/// 
/// ## Returns
/// 
/// If successful, this function returns a `Json<AbSharedProfilesResponse>` object containing the shared profiles in the address book.  <br>
#[openapi(tag = "address book")]
#[post("/api/ab/shared/add", format = "application/json", data = "<request>")]
async fn ab_shared_add(
    state: &State<ApiState>,
    user: AuthenticatedAdmin,
    request: Json<AbSharedAddRequest>,
) -> Result<Json<AbSharedProfilesResponse>, status::Unauthorized<()>> {
    let name = request.0.name;
    let note = request.0.note;
    let owner = guid_into_uuid(user.info.user_id.clone()).unwrap();
    let ab_uuid = state.add_shared_address_book(name.as_str(),owner.as_str()).await;
    if ab_uuid.is_none() {
        return Err(status::Unauthorized::<()>(()));
    }
    let ab_uuid = ab_uuid.unwrap();
    state
        .log_console(Some(&user.info.user_id), utils::console_log::TYP_ADDRESS_BOOK, utils::console_log::IOP_ADD_ADDRESS_BOOK,
            serde_json::json!({ "guid": ab_uuid, "name": name }))
        .await;
    let shared_profile = AbProfile {
        guid: ab_uuid,
        name: name,
        owner: owner,
        rule: 3,
        note: note,
        ..Default::default()
    };
    let mut ab_shared_profiles = AbSharedProfilesResponse::default();
    ab_shared_profiles.data.push(shared_profile);
    Ok(Json(ab_shared_profiles))
}

/// # Delete shared profiles
///
/// This function is an API endpoint that deletes shared profiles from an address book.
/// It is tagged with "address book" for OpenAPI documentation.
/// 
/// ## Parameters
/// 
/// - `request`: A JSON object containing an array of shared profile GUIDs to be deleted.
/// 
/// ## Returns
/// 
/// If successful, this function returns an `ActionResponse::Empty` object.
#[openapi(tag = "address book")]
#[delete("/api/ab/shared", format = "application/json", data = "<request>")]
async fn ab_shared_delete(
    state: &State<ApiState>,
    user: AuthenticatedAdmin,
    request: Json<Vec<String>>,
) -> Result<ActionResponse, status::Unauthorized<()>> {
    let shared_profiles_to_delete = request.0;
    let res = state.delete_shared_address_books(shared_profiles_to_delete.clone()).await;
    if res.is_some() {
        state
            .log_console(Some(&user.info.user_id), utils::console_log::TYP_ADDRESS_BOOK, utils::console_log::IOP_DELETE_ADDRESS_BOOK,
                serde_json::json!({ "guids": shared_profiles_to_delete }))
            .await;
    }
    Ok(ActionResponse::Empty)
}

/// # Update shared profile name
/// 
/// This function is an API endpoint that updates the name of a shared profile in an address book.
/// It is tagged with "address book" for OpenAPI documentation.
/// 
/// ## Parameters
/// 
/// - `request`: A JSON object containing the updated shared profile information.
/// 
/// ## Returns
/// 
/// If successful, this function returns a `Json<AbSharedProfilesResponse>` object containing the updated shared profile information.
#[openapi(tag = "address book")]
#[put("/api/ab/shared/update/profile", format = "application/json", data = "<request>")]
async fn ab_shared_name(
    state: &State<ApiState>,
    user: AuthenticatedAdmin,
    request: Json<AbSharedNameRequest>,
) -> Result<Json<AbSharedProfilesResponse>, Status> {
    let shared_profile = request.0;
    let Some(name) = shared_profile.name.filter(|n| !n.trim().is_empty()) else {
        return Err(Status::BadRequest);
    };
    let res = state.update_shared_address_book(shared_profile.guid.as_str(), name.as_str()).await;
    if res.is_some() {
        state
            .log_console(Some(&user.info.user_id), utils::console_log::TYP_ADDRESS_BOOK, utils::console_log::IOP_CHANGE_ADDRESS_BOOK_NAME,
                serde_json::json!({ "guid": shared_profile.guid, "name": name }))
            .await;
    }
    let shared_profiles = state.get_shared_address_books(user.info.user_id).await;
    let mut ab_shared_profiles = AbSharedProfilesResponse::default();
    for ab in shared_profiles.expect("shared_profiles is None") {
        let address_book = AbProfile {
            guid: ab.ab,
            name: ab.name.unwrap_or("".to_string()),
            owner: guid_into_uuid(ab.owner.expect("Invalid owner")).expect("Invalid GUID"),
            rule: 3,
            ..Default::default()
        };
        ab_shared_profiles.data.push(address_book);
    }
    Ok(Json(ab_shared_profiles))
}

async fn webconsole_index_multi() -> Redirect {
    Redirect::to(uri!("/ui/"))
}

#[openapi(tag = "webconsole")]
#[get("/index.html")]
async fn webconsole_index_html() -> Redirect {
    webconsole_index_multi().await
}

#[openapi(tag = "webconsole")]
#[get("/")]
async fn webconsole_index() -> Redirect {
    webconsole_index_multi().await
}

const STATIC_DIR: Dir = include_dir!("webconsole/dist");
#[derive(Debug)]
struct StaticFileResponse(Vec<u8>, ContentType);

#[async_trait]
impl<'r> Responder<'r, 'r> for StaticFileResponse {
    fn respond_to(self, _: &'r Request<'_>) -> rocket::response::Result<'static> {
        Response::build()
            .header(self.1)
            .header(Header {
                name: "Cache-Control".into(),
                value: "max-age=604800".into(), // 1 week
            })
            .sized_body(self.0.len(), Cursor::new(self.0))
            .ok()
    }
}

#[get("/favicon.ico")]
async fn favicon() -> Redirect {
    Redirect::to(uri!("/ui/favicon.ico"))
}

/// Retrieves a static file from the webconsole/dist directory
///
/// # Arguments
///
/// * `path` - the path to the file relative to the webconsole/dist directory
///
/// # Returns
///
/// * `Some(StaticFileResponse)` if the file exists, containing the file data and content type
/// * `None` if the file does not exist
#[get("/ui/<path..>")]
async fn webconsole_vue(path: PathBuf) -> Option<StaticFileResponse> {
    if env::var("VITE_DEVELOPMENT").is_ok() {
        let vite_base = env::var("VITE_DEVELOPMENT").unwrap_or("http://localhost:5173".to_string());
        let url = format!("{}/ui/{}", vite_base, path.to_str().unwrap_or(""));
        let response = reqwest::get(&url).await.unwrap();
        let content_type = response
            .headers()
            .get("content-type")
            .unwrap()
            .to_str()
            .unwrap()
            .parse::<ContentType>()
            .unwrap();
        let bytes = response.bytes().await.unwrap();
        let response_content: Vec<u8> = bytes.iter().map(|byte| *byte).collect();
        let content = StaticFileResponse(response_content, content_type);
        return Some(content);
    }

    let path = path.to_str().unwrap_or("");
    let file = STATIC_DIR.get_file(path).map(|file| {
        let content_type = ContentType::from_extension(
            file.path()
                .extension()
                .unwrap_or_default()
                .to_str()
                .unwrap(),
        )
        .unwrap_or(ContentType::Binary);
        StaticFileResponse(file.contents().to_vec(), content_type)
    });
    if file.is_some() {
        return file;
    } else {
        let file = STATIC_DIR.get_file("index.html").map(|file| {
            let content_type = ContentType::from_extension(
                file.path()
                    .extension()
                    .unwrap_or_default()
                    .to_str()
                    .unwrap(),
            )
            .unwrap_or(ContentType::Binary);
            StaticFileResponse(file.contents().to_vec(), content_type)
        });
        return file;
    }
}

#[cfg(test)]
mod tests {
    use super::{access_line, Drain};
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};

    /// Sends `body` signed as the test device (rustdesk docs/design-signed-device-calls.md).
    trait SignedBody {
        fn signed_body(self, path: &str, body: impl AsRef<[u8]>) -> Self;
    }

    impl SignedBody for rocket::local::asynchronous::LocalRequest<'_> {
        fn signed_body(self, path: &str, body: impl AsRef<[u8]>) -> Self {
            let header = state::device_call::testing::test_header(path, body.as_ref());
            self.header(rocket::http::Header::new(state::device_call::HEADER, header)).body(body)
        }
    }

    #[tokio::test]
    async fn drain_ends_after_a_quiet_period() {
        let d = Drain::new();
        let t = Instant::now();
        d.wait_quiet(Duration::from_millis(300), Duration::from_secs(5), std::future::pending()).await;
        assert!(d.draining.load(Ordering::Relaxed));
        assert!(t.elapsed() >= Duration::from_millis(300) && t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
    }

    #[tokio::test]
    async fn drain_waits_while_requests_arrive_up_to_the_cap() {
        let d = std::sync::Arc::new(Drain::new());
        let busy = d.clone();
        let feeder = tokio::spawn(async move {
            loop {
                busy.last_request_ms.store(busy.now_ms(), Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        let t = Instant::now();
        d.wait_quiet(Duration::from_millis(300), Duration::from_millis(900), std::future::pending()).await;
        feeder.abort();
        assert!(t.elapsed() >= Duration::from_millis(900), "requests kept arriving, so only the cap ends it: {:?}", t.elapsed());
    }

    #[tokio::test]
    async fn drain_stops_early_on_a_second_signal() {
        let d = Drain::new();
        let t = Instant::now();
        d.wait_quiet(Duration::from_secs(5), Duration::from_secs(10), tokio::time::sleep(Duration::from_millis(100))).await;
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
    }

    use super::*;
    use rocket::http::{ContentType, Header, Status};
    use rocket::local::asynchronous::Client;

    fn headers(pairs: &[(&str, &str)]) -> std::collections::HashMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    fn nets(cidrs: &[&str]) -> Vec<ipnetwork::IpNetwork> {
        cidrs.iter().map(|c| c.parse().unwrap()).collect()
    }

    #[test]
    fn client_ip_ignores_x_real_ip_even_from_a_trusted_peer() {
        let h = headers(&[("x-real-ip", "203.0.113.5")]);
        let peer = Some("10.244.1.2:4000".parse().unwrap());
        assert_eq!(client_ip(&h, peer, Some(&nets(&["10.244.0.0/16"]))).as_deref(), Some("10.244.1.2"));
    }

    #[test]
    fn client_ip_ignores_headers_from_an_untrusted_peer() {
        let h = headers(&[("x-forwarded-for", "203.0.113.5")]);
        let peer = Some("192.0.2.9:4000".parse().unwrap());
        assert_eq!(client_ip(&h, peer, Some(&nets(&["10.244.0.0/16"]))).as_deref(), Some("192.0.2.9"));
    }

    #[test]
    fn client_ip_with_an_empty_trusted_list_trusts_no_peer() {
        let h = headers(&[("x-forwarded-for", "203.0.113.5")]);
        assert_eq!(client_ip(&h, Some("10.244.1.2:4000".parse().unwrap()), Some(&[])).as_deref(), Some("10.244.1.2"));
    }

    #[test]
    fn client_ip_takes_the_last_untrusted_forwarded_entry() {
        let h = headers(&[("x-forwarded-for", "198.51.100.1, 203.0.113.5, 10.244.3.3")]);
        let peer = Some("10.244.1.2:4000".parse().unwrap());
        assert_eq!(client_ip(&h, peer, Some(&nets(&["10.244.0.0/16"]))).as_deref(), Some("203.0.113.5"));
    }

    #[test]
    fn client_ip_falls_back_to_the_peer() {
        assert_eq!(client_ip(&headers(&[]), Some("192.0.2.9:4000".parse().unwrap()), Some(&[])).as_deref(), Some("192.0.2.9"));
        assert_eq!(client_ip(&headers(&[("x-forwarded-for", "not an ip")]), Some("192.0.2.9:4000".parse().unwrap()), Some(&[])).as_deref(), Some("192.0.2.9"));
    }

    #[test]
    fn audit_query_offset_saturates_instead_of_overflowing() {
        let q = audit_query(Some(i64::MAX), None, None, None, None).unwrap();
        assert_eq!(q.offset, i64::MAX);
        assert_eq!(q.limit, 10);
    }

    #[test]
    fn client_ip_stops_the_forwarded_walk_at_an_ip_port_hop() {
        let h = headers(&[("x-forwarded-for", "198.51.100.1, 198.51.100.4:5678, 10.244.3.3")]);
        let peer = Some("10.244.1.2:4000".parse().unwrap());
        assert_eq!(client_ip(&h, peer, Some(&nets(&["10.244.0.0/16"]))).as_deref(), Some("10.244.3.3"));
    }

    #[test]
    fn client_ip_stops_the_forwarded_walk_at_an_unknown_hop() {
        let peer = Some("10.244.1.2:4000".parse().unwrap());
        let h = headers(&[("x-forwarded-for", "198.51.100.1, unknown, 10.244.3.3")]);
        assert_eq!(client_ip(&h, peer, Some(&nets(&["10.244.0.0/16"]))).as_deref(), Some("10.244.3.3"));
        let h = headers(&[("x-forwarded-for", "198.51.100.1, unknown")]);
        assert_eq!(client_ip(&h, peer, Some(&nets(&["10.244.0.0/16"]))).as_deref(), Some("10.244.1.2"));
    }

    #[test]
    fn client_ip_without_a_remote_ignores_headers_when_proxies_are_configured() {
        let h = headers(&[("x-forwarded-for", "203.0.113.5")]);
        assert_eq!(client_ip(&h, None, Some(&nets(&["10.244.0.0/16"]))), None);
        assert_eq!(client_ip(&h, None, Some(&[])), None);
    }

    #[test]
    fn client_ip_trusts_no_peer_when_the_trusted_list_is_invalid() {
        let h = headers(&[("x-real-ip", "203.0.113.5"), ("x-forwarded-for", "198.51.100.1")]);
        assert_eq!(client_ip(&h, Some("10.244.1.2:4000".parse().unwrap()), None).as_deref(), Some("10.244.1.2"));
        assert_eq!(client_ip(&h, None, None), None);
    }

    #[test]
    fn parse_trusted_proxies_accepts_valid_and_empty_values() {
        assert_eq!(parse_trusted_proxies("10.244.0.0/16, 2001:db8::/32").unwrap(), nets(&["10.244.0.0/16", "2001:db8::/32"]));
        assert_eq!(parse_trusted_proxies("").unwrap(), vec![]);
        assert_eq!(parse_trusted_proxies("  ").unwrap(), vec![]);
    }

    #[test]
    fn parse_trusted_proxies_rejects_invalid_entries() {
        let err = parse_trusted_proxies("10.244.0.0/16, bogus").unwrap_err();
        assert!(err.contains("bogus"), "{err}");
        assert!(parse_trusted_proxies("10.244.0.0/16;10.0.0.0/8").is_err());
        assert!(parse_trusted_proxies("10.244.0.0/33").unwrap_err().contains("10.244.0.0/33"));
    }

    #[test]
    fn audit_export_env_goes_into_the_figment() {
        std::env::set_var("AUDIT_EXPORT_ENDPOINT", "https://otel.example.com:4318");
        let f = merge_audit_export_env(Figment::new());
        std::env::remove_var("AUDIT_EXPORT_ENDPOINT");
        assert_eq!(f.extract_inner::<String>("audit_export_endpoint").unwrap(), "https://otel.example.com:4318");
        assert!(f.extract_inner::<String>("audit_export_tls_dir").is_err());
    }

    #[test]
    fn database_url_is_required() {
        std::env::remove_var("DATABASE_URL");
        let err = database_url_from_env().unwrap_err();
        assert!(err.contains("DATABASE_URL"), "{err}");

        std::env::set_var("DATABASE_URL", "postgres://u:p@h/db");
        assert_eq!(database_url_from_env().unwrap(), "postgres://u:p@h/db");
        std::env::remove_var("DATABASE_URL");
    }

    async fn test_client() -> Client {
        let db_url = state::testing::fresh_database_url().await;
        let figment = rocket::Config::figment()
            .merge(("public_url", "https://rustdesk.example.com"))
            .merge(("secret_key", "wJq+s/xvwZjmMX3ev0p4gQTs9Ej5wt0brsk3ZGhoBTg="));
        let rocket = build_rocket_with_db(figment, &db_url).await;
        Client::tracked(rocket).await.unwrap()
    }

    /// Session for `name` as if it had logged in through OIDC.
    async fn oidc_token(client: &Client, name: &str) -> String {
        let state = client.rocket().state::<ApiState>().unwrap();
        let (_, token) = state.test_oidc_login(&name.to_string()).await.unwrap();
        token.to_base64()
    }

    async fn login_admin(client: &Client) -> String {
        let state = client.rocket().state::<ApiState>().unwrap();
        state.test_oidc_login(&"admin".to_string()).await;
        state.set_admin("admin@example.org", true).await.unwrap();
        oidc_token(client, "admin").await
    }

    fn auth_header(token: &str) -> Header<'static> {
        Header::new("Authorization", format!("Bearer {}", token))
    }

    #[rocket::async_test]
    async fn test_password_login_is_rejected_for_the_admin() {
        let client = test_client().await;
        login_admin(&client).await;
        let resp = client
            .post("/api/login")
            .header(ContentType::JSON)
            .body(r#"{"username":"admin","password":"Hello,world!","id":"test","uuid":"test-uuid"}"#)
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Unauthorized);
    }

    #[rocket::async_test]
    async fn test_login_wrong_password() {
        let client = test_client().await;
        let resp = client
            .post("/api/login")
            .header(ContentType::JSON)
            .body(r#"{"username":"admin","password":"wrong","id":"test","uuid":"test-uuid"}"#)
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Unauthorized);
    }

    #[rocket::async_test]
    async fn test_login_nonexistent_user() {
        let client = test_client().await;
        let resp = client
            .post("/api/login")
            .header(ContentType::JSON)
            .body(r#"{"username":"nobody","password":"pass","id":"test","uuid":"test-uuid"}"#)
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Unauthorized);
    }

    #[rocket::async_test]
    async fn test_current_user_authenticated() {
        let client = test_client().await;
        let token = login_admin(&client).await;
        let resp = client
            .post("/api/currentUser")
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .body(r#"{"id":"test","uuid":"test-uuid"}"#)
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
        let body: serde_json::Value = resp.into_json().await.unwrap();
        assert_eq!(body["error"], false);
        assert_eq!(body["name"], "admin");
    }

    #[rocket::async_test]
    async fn test_current_user_unauthenticated() {
        let client = test_client().await;
        let resp = client
            .post("/api/currentUser")
            .header(ContentType::JSON)
            .body(r#"{"id":"test","uuid":"test-uuid"}"#)
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Unauthorized);
    }

    #[rocket::async_test]
    async fn test_audit_no_auth_required() {
        let client = test_client().await;
        let resp = client
            .post("/api/audit")
            .header(ContentType::JSON)
            .body(r#"{"action":"test","id":"1","ip":"127.0.0.1"}"#)
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
    }

    /// Posts one signed device record and expects 200.
    async fn post_record(client: &Client, path: &str, body: &str) {
        let resp = client.post(path).header(ContentType::JSON).signed_body(path, body).dispatch().await;
        assert_eq!(resp.status(), Status::Ok, "{path} {body}");
    }

    #[rocket::async_test]
    async fn test_audit_records_link_to_their_connection() {
        let client = test_client().await;
        let state = client.rocket().state::<ApiState>().unwrap();
        state.test_register_device("dev-link", "dXVpZA==").await;
        state.test_register_device("dev-other", "b3RoZXI=").await;
        let admin = login_admin(&client).await;
        let conn = |cid: i64, action: &str, nonce: &str| format!(
            r#"{{"id":"dev-link","uuid":"dXVpZA==","conn_id":{cid},"session_id":1,"nonce":"{nonce}","ip":"203.0.113.10","action":"{action}"}}"#);
        let file = |dev: &str, uuid: &str, cid: i64, nonce: &str| format!(
            r#"{{"id":"{dev}","uuid":"{uuid}","peer_id":"987654321","conn_id":{cid},"type":1,"path":"/tmp/{nonce}","is_file":true,"info":"{{}}","nonce":"{nonce}"}}"#);

        // First run of the device: connection 1 opens, a file, then it closes, then a late file.
        post_record(&client, "/api/audit/conn", &conn(1, "new", "c1")).await;
        post_record(&client, "/api/audit/file", &file("dev-link", "dXVpZA==", 1, "f-in")).await;
        post_record(&client, "/api/audit/conn", &conn(1, "close", "c1-close")).await;
        post_record(&client, "/api/audit/file", &file("dev-link", "dXVpZA==", 1, "f-late")).await;
        // The device restarted: its counter is back at 1.
        post_record(&client, "/api/audit/conn", &conn(1, "new", "c2")).await;
        post_record(&client, "/api/audit/file", &file("dev-link", "dXVpZA==", 1, "f-second")).await;
        // Another device with the same conn_id.
        post_record(&client, "/api/audit/file", &file("dev-other", "b3RoZXI=", 1, "f-other")).await;
        post_record(&client, "/api/audit/alarm", r#"{"id":"dev-link","uuid":"dXVpZA==","typ":1,"info":"{}","conn_id":1,"nonce":"a1"}"#).await;
        post_record(&client, "/api/audit/clipboard", r#"{"id":"dev-link","uuid":"dXVpZA==","peer_id":"987654321","conn_id":1,"type":1,"format":"text","size":5,"info":"{}","nonce":"cb1"}"#).await;

        let (_, conns) = get_json(&client, &admin, "/api/audits/conn?current=1&pageSize=10&remote=dev-link").await;
        let rows = conns["data"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        let (second, first) = (rows[0]["guid"].as_str().unwrap(), rows[1]["guid"].as_str().unwrap());
        assert_eq!(rows[0]["device_online"], false);

        let (_, files) = get_json(&client, &admin, "/api/audits/file?current=1&pageSize=10").await;
        let conn_of = |path: &str| files["data"].as_array().unwrap().iter()
            .find(|r| r["path"] == path).unwrap()["conn"].clone();
        assert_eq!(conn_of("/tmp/f-in"), first);
        assert_eq!(conn_of("/tmp/f-late"), serde_json::Value::Null, "after close");
        assert_eq!(conn_of("/tmp/f-second"), second, "after a restart the new connection");
        assert_eq!(conn_of("/tmp/f-other"), serde_json::Value::Null, "another device");

        let (_, alarms) = get_json(&client, &admin, "/api/audits/alarm?current=1&pageSize=10&device=dev-link").await;
        assert_eq!(alarms["data"][0]["conn"], second);
        let (_, clips) = get_json(&client, &admin, "/api/audits/clipboard?current=1&pageSize=10&remote=dev-link").await;
        assert_eq!(clips["data"][0]["conn"], second);
    }

    #[rocket::async_test]
    async fn test_audit_conn_filters() {
        let client = test_client().await;
        let state = client.rocket().state::<ApiState>().unwrap();
        state.test_register_device("dev-filter", "dXVpZA==").await;
        state.test_exec_sql("UPDATE peer SET info = '{\"hostname\":\"office-pc-01\"}' WHERE id = 'dev-filter'").await;
        let admin = login_admin(&client).await;
        for (cid, ip) in [(1, "203.0.113.10"), (2, "198.51.100.24")] {
            post_record(&client, "/api/audit/conn", &format!(
                r#"{{"id":"dev-filter","uuid":"dXVpZA==","conn_id":{cid},"session_id":1,"nonce":"n{cid}","ip":"{ip}","action":"new"}}"#)).await;
        }
        // conn 1 ran 10:00-10:30 UTC on 2026-12-01, conn 2 is still open since 11:00.
        state.test_exec_sql("UPDATE audit_conn_event SET created_at = '2026-12-01 10:00:00+00' WHERE action = 'open' AND (info::jsonb->>'conn_id') = '1' AND remote = 'dev-filter'::bytea").await;
        state.test_exec_sql("UPDATE audit_conn_event SET created_at = '2026-12-01 11:00:00+00' WHERE action = 'open' AND (info::jsonb->>'conn_id') = '2' AND remote = 'dev-filter'::bytea").await;
        post_record(&client, "/api/audit/conn", r#"{"id":"dev-filter","uuid":"dXVpZA==","conn_id":1,"session_id":1,"nonce":"c1","action":"close"}"#).await;
        state.test_exec_sql("UPDATE audit_conn_event SET created_at = '2026-12-01 10:30:00+00' WHERE action = 'close' AND conn_guid IN (SELECT guid FROM audit_conn_event WHERE action = 'open' AND remote = 'dev-filter'::bytea AND info::jsonb->>'conn_id' = '1')").await;

        let ids = |b: &serde_json::Value| b["data"].as_array().unwrap().iter().map(|r| r["conn_id"].as_i64().unwrap()).collect::<Vec<_>>();
        let q = |extra: &str| format!("/api/audits/conn?current=1&pageSize=10&remote=dev-filter{extra}");

        let (_, b) = get_json(&client, &admin, "/api/audits/conn?current=1&pageSize=10&remote=%25office-pc%25").await;
        assert_eq!(ids(&b), [2, 1], "remote matches the hostname");
        let (_, b) = get_json(&client, &admin, &q("&viewer=%25198.51.100%25")).await;
        assert_eq!(ids(&b), [2]);
        // Started before the range and ended inside it: 10:15 - 10:45.
        let (_, b) = get_json(&client, &admin, &q("&from=1796120100&to=1796121900")).await;
        assert_eq!(ids(&b), [1]);
        // Still open: in every range after its start (2026-12-02 00:00 on).
        let (_, b) = get_json(&client, &admin, &q("&from=1796169600")).await;
        assert_eq!(ids(&b), [2]);
        // Ended before the range: 10:40 - 10:50.
        let (_, b) = get_json(&client, &admin, &q("&from=1796121600&to=1796122200")).await;
        assert!(ids(&b).is_empty());
        let (_, b) = get_json(&client, &admin, &q("&user=%25nobody%25")).await;
        assert!(ids(&b).is_empty());
        let (status, _) = get_json(&client, &admin, &q("&from=yesterday")).await;
        assert_eq!(status, Status::BadRequest);
        let (status, _) = get_json(&client, &admin, &q("&to=99999999999999")).await;
        assert_eq!(status, Status::BadRequest);
    }

    #[rocket::async_test]
    async fn test_audit_user_filter() {
        let client = test_client().await;
        let state = client.rocket().state::<ApiState>().unwrap();
        state.test_register_device("dev-user-filter", "dXVpZA==").await;
        let admin = login_admin(&client).await;
        create_user_and_login(&client, &admin, "trace-a").await;
        create_user_and_login(&client, &admin, "trace-b").await;
        let dev = r#""id":"dev-user-filter","uuid":"dXVpZA==""#;
        for cid in [1, 2] {
            post_record(&client, "/api/audit/file", &format!(r#"{{{dev},"peer_id":"987654321","conn_id":{cid},"type":1,"path":"/tmp/a","is_file":true,"info":"{{}}","nonce":"uf-f{cid}"}}"#)).await;
            post_record(&client, "/api/audit/clipboard", &format!(r#"{{{dev},"peer_id":"987654321","conn_id":{cid},"type":1,"format":"text","size":5,"info":"{{}}","nonce":"uf-c{cid}"}}"#)).await;
            post_record(&client, "/api/audit/alarm", &format!(r#"{{{dev},"typ":1,"info":"{{}}","conn_id":{cid},"nonce":"uf-a{cid}"}}"#)).await;
        }
        post_record(&client, "/api/audit/file", &format!(r#"{{{dev},"peer_id":"987654321","conn_id":3,"type":1,"path":"/tmp/b","is_file":true,"info":"{{}}","nonce":"uf-f3"}}"#)).await;
        for (table, k) in [("audit_file", "f"), ("audit_clipboard", "c"), ("audit_alarm", "a")] {
            for (cid, name) in [(1, "trace-a"), (2, "trace-b")] {
                state.test_exec_sql(&format!("UPDATE {table} SET \"user\" = (SELECT guid FROM \"user\" WHERE name = '{name}') WHERE info::jsonb->>'nonce' = 'uf-{k}{cid}'")).await;
            }
        }
        state.test_exec_sql("UPDATE audit_file SET \"user\" = NULL WHERE info::jsonb->>'nonce' = 'uf-f3'").await;

        for (path, dev_param, all) in [("file", "remote", 3), ("clipboard", "remote", 2), ("alarm", "device", 2)] {
            let q = |extra: &str| format!("/api/audits/{path}?current=1&pageSize=10&{dev_param}=dev-user-filter{extra}");
            let (_, b) = get_json(&client, &admin, &q("&user=%25trace-a%25")).await;
            let rows = b["data"].as_array().unwrap();
            assert_eq!(rows.len(), 1, "{path}: one trace-a row");
            assert!(rows.iter().all(|r| r["user"] == "trace-a"), "{path}: {b}");
            assert_eq!(b["total"], 1, "{path}: total uses the filter");
            let (_, b) = get_json(&client, &admin, &q("&user=%25nobody%25")).await;
            assert!(b["data"].as_array().unwrap().is_empty(), "{path}");
            assert_eq!(b["total"], 0, "{path}");
            let (_, b) = get_json(&client, &admin, &q("")).await;
            assert_eq!(b["data"].as_array().unwrap().len(), all, "{path}: no filter shows every row");
        }
    }

    #[rocket::async_test]
    async fn test_overview() {
        let client = test_client().await;
        let state = client.rocket().state::<ApiState>().unwrap();
        for id in ["ov-on", "ov-pending", "ov-off"] {
            state.test_register_device(id, "dXVpZA==").await;
        }
        state.test_exec_sql("UPDATE peer SET admission = 1").await;
        state.test_exec_sql("UPDATE peer SET last_online = now()::text WHERE id = 'ov-on'").await;
        state.test_exec_sql("UPDATE peer SET admission = 0 WHERE id = 'ov-pending'").await;
        let admin = login_admin(&client).await;
        let dev = r#""id":"ov-on","uuid":"dXVpZA==""#;
        post_record(&client, "/api/audit/alarm", &format!(r#"{{{dev},"typ":1,"info":"{{}}","conn_id":1,"nonce":"ov-a1"}}"#)).await;
        post_record(&client, "/api/audit/alarm", &format!(r#"{{{dev},"typ":1,"info":"{{}}","conn_id":1,"nonce":"ov-a2"}}"#)).await;
        state.test_exec_sql("UPDATE audit_alarm SET created_at = now() - interval '25 hours' WHERE info::jsonb->>'nonce' = 'ov-a2'").await;
        post_record(&client, "/api/audit/conn", &format!(r#"{{{dev},"conn_id":1,"session_id":1,"nonce":"ov-c1","ip":"203.0.113.1","action":"new"}}"#)).await;
        post_record(&client, "/api/audit/conn", &format!(r#"{{{dev},"conn_id":2,"session_id":2,"nonce":"ov-c2","ip":"203.0.113.2","action":"new"}}"#)).await;
        post_record(&client, "/api/audit/conn", &format!(r#"{{{dev},"conn_id":2,"session_id":2,"nonce":"ov-c3","action":"close"}}"#)).await;

        let (status, b) = get_json(&client, &admin, "/api/overview").await;
        assert_eq!(status, Status::Ok, "{b}");
        assert_eq!(b["devices"]["total"], 3, "{b}");
        assert_eq!(b["devices"]["online"], 1, "{b}");
        assert_eq!(b["devices"]["pending"], 1, "{b}");
        assert_eq!(b["connections_active"], 1, "{b}");
        assert_eq!(b["alarms_24h"], 1, "{b}");
        let (_, list) = get_json(&client, &admin, "/api/peer-list?current=1&pageSize=1&online=true").await;
        assert_eq!(b["devices"]["online"], list["total"], "same rule as the device list");
        assert_eq!(b["export_status"]["state"], "not_configured");
        assert_eq!(b["settings"]["audit_export"], false);
        assert_eq!(b["settings"]["device_admission"], device_admission());
        assert_eq!(b["settings"]["same_user_access"], same_user_access());
        assert_eq!(b["settings"]["admission_webhook"], false);
        assert_eq!(b["settings"]["oauth2_create_user"], state::oauth2_create_user());

        let (user, _) = create_user_and_login(&client, &admin, "ov-user").await;
        assert_eq!(get_json(&client, &user, "/api/overview").await.0, Status::Unauthorized);
    }

    #[rocket::async_test]
    async fn test_audit_conn_detail() {
        let client = test_client().await;
        let state = client.rocket().state::<ApiState>().unwrap();
        state.test_register_device("dev-detail", "dXVpZA==").await;
        let admin = login_admin(&client).await;
        let (user, _) = create_user_and_login(&client, &admin, "detail-user").await;
        let base = r#""id":"dev-detail","uuid":"dXVpZA==","conn_id":4,"session_id":9"#;
        post_record(&client, "/api/audit/conn", &format!(r#"{{{base},"nonce":"o","ip":"203.0.113.10","action":"new"}}"#)).await;
        post_record(&client, "/api/audit/conn", &format!(r#"{{{base},"nonce":"z","peer":["987654321","viewer"],"type":0}}"#)).await;
        post_record(&client, "/api/audit/clipboard", r#"{"id":"dev-detail","uuid":"dXVpZA==","peer_id":"987654321","conn_id":4,"type":1,"format":"text","size":5,"info":"{}","nonce":"cb"}"#).await;
        post_record(&client, "/api/audit/alarm", r#"{"id":"dev-detail","uuid":"dXVpZA==","typ":1,"info":"{}","conn_id":4,"nonce":"al"}"#).await;
        post_record(&client, "/api/audit/file", r#"{"id":"dev-detail","uuid":"dXVpZA==","peer_id":"987654321","conn_id":4,"type":1,"path":"/tmp/a","is_file":true,"info":"{}","nonce":"f"}"#).await;
        post_record(&client, "/api/audit/conn", &format!(r#"{{{base},"nonce":"c","action":"close"}}"#)).await;

        let (_, list) = get_json(&client, &admin, "/api/audits/conn?current=1&pageSize=1&remote=dev-detail").await;
        let guid = list["data"][0]["guid"].as_str().unwrap().to_string();
        let uri = format!("/api/audits/conn/{guid}");

        let (status, _) = get_json(&client, &user, &uri).await;
        assert_eq!(status, Status::Unauthorized);
        let (status, _) = get_json(&client, &admin, "/api/audits/conn/00000000-0000-0000-0000-000000000000").await;
        assert_eq!(status, Status::NotFound);
        let (status, _) = get_json(&client, &admin, "/api/audits/conn/not-a-guid").await;
        assert_eq!(status, Status::NotFound);

        let (status, body) = get_json(&client, &admin, &uri).await;
        assert_eq!(status, Status::Ok);
        assert_eq!(body["conn"]["guid"], guid.as_str());
        assert_eq!(body["truncated"], false);
        let seq: Vec<String> = body["events"].as_array().unwrap().iter().map(|e| {
            let kind = e["kind"].as_str().unwrap();
            if kind == "conn" { e["row"]["action"].as_str().unwrap().to_string() } else { kind.to_string() }
        }).collect();
        assert_eq!(seq, ["open", "authorized", "clipboard", "alarm", "file", "close"]);
        assert_eq!(body["events"][0]["row"]["info"]["ip"], "203.0.113.10");
        assert_eq!(body["events"][4]["row"]["path"], "/tmp/a");
    }

    #[rocket::async_test]
    async fn test_audit_conn_new() {
        let client = test_client().await;
        client.rocket().state::<ApiState>().unwrap().test_register_device("peer1", "dXVpZA==").await;
        let resp = client
            .post("/api/audit/conn")
            .header(ContentType::JSON)
            .signed_body("/api/audit/conn", r#"{"id":"peer1","uuid":"dXVpZA==","conn_id":1,"session_id":100,"nonce":"n1","ip":"10.0.0.1","action":"new"}"#)
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
        // Any other body makes the client retry the record (docs/audit-api-spec.md §2.3).
        assert_eq!(resp.into_string().await.unwrap(), "");
    }

    #[rocket::async_test]
    async fn test_audit_conn_close() {
        let client = test_client().await;
        client.rocket().state::<ApiState>().unwrap().test_register_device("peer2", "dXVpZA==").await;
        let resp = client
            .post("/api/audit/conn")
            .header(ContentType::JSON)
            .signed_body("/api/audit/conn", r#"{"id":"peer2","uuid":"dXVpZA==","conn_id":1,"session_id":200,"nonce":"n2","ip":"10.0.0.2","action":"new"}"#)
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);

        let resp = client
            .post("/api/audit/conn")
            .header(ContentType::JSON)
            .signed_body("/api/audit/conn", r#"{"id":"peer2","uuid":"dXVpZA==","conn_id":1,"session_id":200,"nonce":"n3","action":"close"}"#)
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
        assert_eq!(resp.into_string().await.unwrap(), "");
    }

    #[rocket::async_test]
    async fn test_audit_conn_active() {
        let client = test_client().await;
        client.rocket().state::<ApiState>().unwrap().test_register_device("peer3", "dXVpZA==").await;
        let token = login_admin(&client).await;
        let resp = client
            .post("/api/audit/conn")
            .header(ContentType::JSON)
            .signed_body("/api/audit/conn", r#"{"id":"peer3","uuid":"dXVpZA==","conn_id":1,"session_id":0,"nonce":"n4","ip":"10.0.0.3","action":"new"}"#)
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
        let resp = client
            .post("/api/audit/conn")
            .header(ContentType::JSON)
            .signed_body("/api/audit/conn", r#"{"peer":["111","viewer"],"type":0,"id":"peer3","uuid":"dXVpZA==","conn_id":1,"session_id":300,"nonce":"n5"}"#)
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);

        let resp = client
            .get("/api/audit/conn/active?id=peer3&session_id=300&conn_type=0")
            .header(auth_header(&token))
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
        let body = resp.into_string().await.unwrap();
        let guid: String = serde_json::from_str(&body).unwrap();
        assert!(uuid::Uuid::parse_str(&guid).is_ok(), "expected a row GUID, got {body}");
    }

    #[rocket::async_test]
    async fn test_audit_conn_active_requires_auth() {
        let client = test_client().await;
        let resp = client
            .get("/api/audit/conn/active?id=peer3&session_id=300&conn_type=0")
            .dispatch()
            .await;
        assert!(resp.status() == Status::Unauthorized || resp.status() == Status::Forbidden);
    }

    #[rocket::async_test]
    async fn test_audit_conn_accepts_u64_session_id() {
        // The client's session_id is a random u64; values above i64::MAX must not be rejected.
        let client = test_client().await;
        client.rocket().state::<ApiState>().unwrap().test_register_device("peer_u64", "dXVpZA==").await;
        let resp = client
            .post("/api/audit/conn")
            .header(ContentType::JSON)
            .signed_body("/api/audit/conn", r#"{"id":"peer_u64","uuid":"dXVpZA==","conn_id":1,"session_id":18446744073709551615,"nonce":"n_u64","ip":"10.0.0.9","action":"close"}"#)
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
    }

    #[rocket::async_test]
    async fn test_audit_file() {
        let client = test_client().await;
        client.rocket().state::<ApiState>().unwrap().test_register_device("peer4", "dXVpZA==").await;
        let resp = client
            .post("/api/audit/file")
            .header(ContentType::JSON)
            .signed_body("/api/audit/file", r#"{"id":"peer4","uuid":"dXVpZA==","peer_id":"remote1","conn_id":1,"type":1,"path":"/tmp/file.txt","is_file":true,"info":"{}","nonce":"nf1"}"#)
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
    }

    #[rocket::async_test]
    async fn test_audit_alarm() {
        let client = test_client().await;
        client.rocket().state::<ApiState>().unwrap().test_register_device("peer5", "dXVpZA==").await;
        let resp = client
            .post("/api/audit/alarm")
            .header(ContentType::JSON)
            .signed_body("/api/audit/alarm", r#"{"id":"peer5","uuid":"dXVpZA==","typ":1,"info":"{}","conn_id":1,"nonce":"na1"}"#)
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
    }

    #[rocket::async_test]
    async fn test_audit_conn_nonce_dedup() {
        let client = test_client().await;
        client.rocket().state::<ApiState>().unwrap().test_register_device("peer6", "dXVpZA==").await;
        let resp = client
            .post("/api/audit/conn")
            .header(ContentType::JSON)
            .signed_body("/api/audit/conn", r#"{"id":"peer6","uuid":"dXVpZA==","conn_id":1,"session_id":600,"nonce":"dedup1","ip":"10.0.0.6","action":"new"}"#)
            .dispatch()
            .await;
        assert_eq!(resp.into_string().await.unwrap(), "");

        // A retry of a stored record is answered as stored, not as an error.
        let resp = client
            .post("/api/audit/conn")
            .header(ContentType::JSON)
            .signed_body("/api/audit/conn", r#"{"id":"peer6","uuid":"dXVpZA==","conn_id":1,"session_id":600,"nonce":"dedup1","ip":"10.0.0.6","action":"new"}"#)
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
        assert_eq!(resp.into_string().await.unwrap(), "");
    }

    #[rocket::async_test]
    async fn test_audit_file_nonce_dedup() {
        let client = test_client().await;
        client.rocket().state::<ApiState>().unwrap().test_register_device("peer7", "dXVpZA==").await;
        let resp = client
            .post("/api/audit/file")
            .header(ContentType::JSON)
            .signed_body("/api/audit/file", r#"{"id":"peer7","uuid":"dXVpZA==","peer_id":"remote7","conn_id":1,"type":1,"path":"/tmp/f.txt","is_file":true,"info":"{}","nonce":"fdedup1"}"#)
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);

        let resp = client
            .post("/api/audit/file")
            .header(ContentType::JSON)
            .signed_body("/api/audit/file", r#"{"id":"peer7","uuid":"dXVpZA==","peer_id":"remote7","conn_id":1,"type":1,"path":"/tmp/f.txt","is_file":true,"info":"{}","nonce":"fdedup1"}"#)
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
    }

    #[rocket::async_test]
    async fn test_heartbeat() {
        let client = test_client().await;
        client.rocket().state::<ApiState>().unwrap().test_register_device("test-peer", "dXVpZA==").await;
        let resp = client
            .post("/api/heartbeat")
            .header(ContentType::JSON)
            .signed_body("/api/heartbeat", r#"{"id":"test-peer","modified_at":0,"uuid":"dXVpZA==","ver":0}"#)
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
        let body: serde_json::Value = resp.into_json().await.unwrap();
        assert!(body["modified_at"].as_i64().unwrap() > 0);
        assert_eq!(body["strategy"]["config_options"], serde_json::json!({}));
    }

    #[rocket::async_test]
    async fn test_sysinfo_unknown_peer() {
        let client = test_client().await;
        let resp = client
            .post("/api/sysinfo")
            .header(ContentType::JSON)
            .signed_body("/api/sysinfo", r#"{"id":"unknown"}"#)
            .dispatch()
            .await;
        // No uuid means no peer key to check the signature against.
        assert_eq!(resp.status(), Status::Unauthorized);
    }

    #[rocket::async_test]
    async fn test_logout() {
        let client = test_client().await;
        let token = login_admin(&client).await;
        let resp = client
            .post("/api/logout")
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .body(r#"{"id":"device","uuid":"uuid"}"#)
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
    }

    #[rocket::async_test]
    async fn test_logout_unauthenticated() {
        let client = test_client().await;
        let resp = client
            .post("/api/logout")
            .header(ContentType::JSON)
            .body(r#"{"id":"device","uuid":"uuid"}"#)
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Unauthorized);
    }

    #[rocket::async_test]
    async fn test_users_list_as_admin() {
        let client = test_client().await;
        let token = login_admin(&client).await;
        let resp = client
            .get("/api/user-list?current=1&pageSize=10")
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
        let body: serde_json::Value = resp.into_json().await.unwrap();
        assert_eq!(body["msg"], "success");
        assert!(body["total"].as_u64().unwrap() >= 1);
    }

    #[rocket::async_test]
    async fn test_users_list_unauthenticated() {
        let client = test_client().await;
        let resp = client
            .get("/api/user-list?current=1&pageSize=10")
            .header(ContentType::JSON)
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Unauthorized);
    }

    #[rocket::async_test]
    async fn test_groups_list_as_admin() {
        let client = test_client().await;
        let token = login_admin(&client).await;
        let resp = client
            .get("/api/groups?current=1&pageSize=10")
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
        let body: serde_json::Value = resp.into_json().await.unwrap();
        assert_eq!(body["msg"], "success");
    }

    #[rocket::async_test]
    async fn test_group_crud() {
        let client = test_client().await;
        let token = login_admin(&client).await;

        let resp = client
            .post("/api/group")
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .body(r#"{"name":"test-group","note":"a test group","allowed_outgoings":[],"allowed_incomings":[]}"#)
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);

        let resp = client
            .get("/api/groups?current=1&pageSize=100")
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
        let body: serde_json::Value = resp.into_json().await.unwrap();
        let groups = body["data"].as_array().unwrap();
        let test_group = groups.iter().find(|g| g["name"] == "test-group");
        assert!(test_group.is_some(), "created group should appear in list");
        let guid = test_group.unwrap()["guid"].as_str().unwrap().to_string();

        let resp = client
            .get(format!("/api/group/{}", guid))
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);

        let resp = client
            .put("/api/group")
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .body(format!(
                r#"{{"guid":"{}","name":"renamed-group","note":"updated","allowed_outgoings":[],"allowed_incomings":[]}}"#,
                guid
            ))
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);

        let resp = client
            .delete(format!("/api/group/{}", guid))
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .body("[]")
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
    }

    #[rocket::async_test]
    async fn test_group_get_not_found() {
        let client = test_client().await;
        let token = login_admin(&client).await;
        let resp = client
            .get("/api/group/nonexistent-guid")
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::NotFound);
    }

    #[rocket::async_test]
    async fn test_user_add_cannot_log_in_with_password() {
        let client = test_client().await;
        let token = login_admin(&client).await;

        let resp = client
            .post("/api/user")
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .body(r#"{"name":"testuser","password":"testpass","confirm-password":"testpass","email":"test@example.com","is_admin":false,"group_name":"Default"}"#)
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);

        let login_resp = client
            .post("/api/login")
            .header(ContentType::JSON)
            .body(r#"{"username":"testuser","password":"testpass","id":"test","uuid":"test-uuid"}"#)
            .dispatch()
            .await;
        assert_eq!(login_resp.status(), Status::Unauthorized, "password login is disabled");
    }

    #[rocket::async_test]
    async fn test_user_delete() {
        let client = test_client().await;
        let token = login_admin(&client).await;

        let resp = client
            .post("/api/user")
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .body(r#"{"name":"deluser","password":"pass","confirm-password":"pass","email":"del@example.com","is_admin":false,"group_name":"Default"}"#)
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);

        let list_resp = client
            .get("/api/user-list?current=1&pageSize=100")
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .dispatch()
            .await;
        let body: serde_json::Value = list_resp.into_json().await.unwrap();
        let users = body["data"].as_array().unwrap();
        let del_user = users.iter().find(|u| u["name"] == "deluser").unwrap();
        let guid = del_user["guid"].as_str().unwrap();

        let resp = client
            .delete("/api/user")
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .body(format!(r#"{{"rows":["{}"]}}"#, guid))
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
    }

    #[rocket::async_test]
    async fn test_peers_empty_db() {
        let client = test_client().await;
        let token = login_admin(&client).await;
        let resp = client
            .get("/api/peers")
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .dispatch()
            .await;
        assert!(resp.status() == Status::Ok || resp.status() == Status::NotFound);
    }


    async fn get_json(client: &Client, token: &str, uri: &str) -> (Status, serde_json::Value) {
        let resp = client.get(uri.to_string()).header(ContentType::JSON).header(auth_header(token)).dispatch().await;
        let status = resp.status();
        (status, resp.into_json().await.unwrap_or_default())
    }

    fn peer_ids(body: &serde_json::Value) -> Vec<String> {
        body["data"].as_array().unwrap().iter().map(|p| p["id"].as_str().unwrap().to_string()).collect()
    }

    /// Devices "dev-admin" (owned by the admin), "dev-user" (owned by `user`) and "dev-none" (no owner).
    async fn owned_devices(client: &Client) -> (String, String) {
        let admin = login_admin(client).await;
        let (user, _) = create_user_and_login(client, &admin, "deviceowner").await;
        let state = client.rocket().state::<ApiState>().unwrap();
        for id in ["dev-admin", "dev-user", "dev-none"] {
            state.test_register_device(id, "dXVpZA==").await;
        }
        state.test_set_device_owner("dev-admin", &admin).await;
        state.test_set_device_owner("dev-user", &user).await;
        (admin, user)
    }

    #[rocket::async_test]
    async fn test_peers_lists_only_the_callers_devices() {
        let client = test_client().await;
        let (admin, user) = owned_devices(&client).await;
        for (token, own) in [(&admin, "dev-admin"), (&user, "dev-user")] {
            let (status, body) = get_json(&client, token, "/api/peers?current=1&pageSize=100").await;
            assert_eq!(status, Status::Ok);
            assert_eq!(peer_ids(&body), [own]);
            assert_eq!(body["total"], 1);
        }
    }

    #[rocket::async_test]
    async fn test_peer_list_is_admin_only_and_lists_every_device() {
        let client = test_client().await;
        let (admin, user) = owned_devices(&client).await;
        assert_eq!(get_json(&client, &user, "/api/peer-list").await.0, Status::Unauthorized);
        let (status, body) = get_json(&client, &admin, "/api/peer-list?current=1&pageSize=100").await;
        assert_eq!(status, Status::Ok);
        assert_eq!(peer_ids(&body), ["dev-admin", "dev-none", "dev-user"]);
        assert_eq!(body["total"], 3);
    }

    #[rocket::async_test]
    async fn test_peer_detail() {
        let client = test_client().await;
        let (admin, user) = owned_devices(&client).await;
        assert_eq!(get_json(&client, &user, "/api/peers/dev-admin").await.0, Status::Unauthorized);
        assert_eq!(get_json(&client, &admin, "/api/peers/no-such-device").await.0, Status::NotFound);

        let (status, body) = get_json(&client, &admin, "/api/peers/dev-admin").await;
        assert_eq!(status, Status::Ok);
        assert_eq!(body["id"], "dev-admin");
        assert_eq!(body["signed_in"], "admin");
        assert_eq!(body["same_user_access"], false);
        assert!(body["policy"]["up_to_date"].is_null(), "no heartbeat yet");
        let (_, body) = get_json(&client, &admin, "/api/peers/dev-none").await;
        assert!(body["signed_in"].is_null());

        // A heartbeat with the current stamp makes the device up to date.
        let resp = client.post("/api/heartbeat").header(ContentType::JSON)
            .signed_body("/api/heartbeat", r#"{"id":"dev-admin","modified_at":0,"uuid":"dXVpZA==","ver":0}"#)
            .dispatch().await;
        let stamp = resp.into_json::<serde_json::Value>().await.unwrap()["modified_at"].as_i64().unwrap();
        let (_, body) = get_json(&client, &admin, "/api/peers/dev-admin").await;
        assert_eq!(body["policy"]["up_to_date"], false, "stamp 0 is old");
        let hb = format!(r#"{{"id":"dev-admin","modified_at":{stamp},"uuid":"dXVpZA==","ver":0}}"#);
        client.post("/api/heartbeat").header(ContentType::JSON).signed_body("/api/heartbeat", &hb).dispatch().await;
        let (_, body) = get_json(&client, &admin, "/api/peers/dev-admin").await;
        assert_eq!(body["policy"]["up_to_date"], true);
        assert_eq!(body["policy"]["policy_modified_at"], stamp);
    }

    async fn device_rows(client: &Client, admin: &str, iop: i64) -> usize {
        let (_, body) = get_json(client, admin, "/api/audits/console?current=1&pageSize=100").await;
        body["data"].as_array().unwrap().iter().filter(|r| r["iop"] == iop && r["info"]["device"] == "dev-user").count()
    }

    async fn post_device(client: &Client, token: &str, guid: &str, action: &str) -> Status {
        client.post(format!("/api/devices/{guid}/{action}")).header(auth_header(token)).dispatch().await.status()
    }

    #[rocket::async_test]
    async fn test_device_disable_and_enable() {
        let client = test_client().await;
        let (admin, user) = owned_devices(&client).await;
        let (_, detail) = get_json(&client, &admin, "/api/peers/dev-user").await;
        let guid = detail["guid"].as_str().unwrap().to_string();

        assert_eq!(post_device(&client, &user, &guid, "disable").await, Status::Unauthorized);
        for action in ["disable", "enable"] {
            assert_eq!(post_device(&client, &admin, "00000000-0000-0000-0000-000000000000", action).await, Status::NotFound);
            assert_eq!(post_device(&client, &admin, "not-a-guid", action).await, Status::NotFound);
        }

        assert_eq!(post_device(&client, &admin, &guid, "disable").await, Status::Ok);
        let (_, body) = get_json(&client, &admin, "/api/peer-list?current=1&pageSize=100").await;
        let row = body["data"].as_array().unwrap().iter().find(|p| p["id"] == "dev-user").unwrap().clone();
        assert_eq!(row["status"], 0);
        let (_, body) = get_json(&client, &user, "/api/peers?current=1&pageSize=100&status=1").await;
        assert!(peer_ids(&body).is_empty());
        let (_, body) = get_json(&client, &user, "/api/peers?current=1&pageSize=100").await;
        assert_eq!(peer_ids(&body), ["dev-user"]);
        assert_eq!(device_rows(&client, &admin, 9).await, 1);

        assert_eq!(post_device(&client, &admin, &guid, "disable").await, Status::Ok);
        assert_eq!(device_rows(&client, &admin, 9).await, 1, "no change, no row");

        assert_eq!(post_device(&client, &admin, &guid, "enable").await, Status::Ok);
        let (_, body) = get_json(&client, &user, "/api/peers?current=1&pageSize=100&status=1").await;
        assert_eq!(peer_ids(&body), ["dev-user"]);
        assert_eq!(device_rows(&client, &admin, 8).await, 1);
    }

    #[rocket::async_test]
    async fn test_peer_list_online_filter() {
        let client = test_client().await;
        let admin = login_admin(&client).await;
        let state = client.rocket().state::<ApiState>().unwrap();
        state.test_register_device("dev-on", "b24=").await;
        state.test_register_device("dev-off", "b2Zm").await;
        let resp = client
            .post("/api/heartbeat")
            .header(ContentType::JSON)
            .signed_body("/api/heartbeat", r#"{"id":"dev-on","modified_at":0,"uuid":"b24=","ver":0}"#)
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
        let (_, body) = get_json(&client, &admin, "/api/peer-list?current=1&pageSize=100&online=true").await;
        assert_eq!(peer_ids(&body), ["dev-on"]);
        assert_eq!(body["total"], 1);
        let (_, body) = get_json(&client, &admin, "/api/peer-list?current=1&pageSize=100&online=false").await;
        assert_eq!(peer_ids(&body), ["dev-off"]);
        let (_, body) = get_json(&client, &admin, "/api/peer-list?current=1&pageSize=100").await;
        assert_eq!(body["total"], 2);
    }

    #[rocket::async_test]
    async fn test_users_returns_only_the_caller() {
        let client = test_client().await;
        let admin = login_admin(&client).await;
        let (user, _) = create_user_and_login(&client, &admin, "listself").await;
        for (token, name) in [(&admin, "admin"), (&user, "listself")] {
            let (status, body) = get_json(&client, token, "/api/users?current=1&pageSize=100").await;
            assert_eq!(status, Status::Ok);
            let names: Vec<_> = body["data"].as_array().unwrap().iter().map(|u| u["name"].as_str().unwrap()).collect();
            assert_eq!(names, [name]);
            assert_eq!(body["total"], 1);
        }
        assert_eq!(get_json(&client, &user, "/api/user-list").await.0, Status::Unauthorized);
    }

    #[rocket::async_test]
    async fn test_ab_get_authenticated() {
        let client = test_client().await;
        let token = login_admin(&client).await;
        let resp = client
            .post("/api/ab/get")
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
    }

    #[rocket::async_test]
    async fn test_ab_personal() {
        let client = test_client().await;
        let token = login_admin(&client).await;
        let resp = client
            .post("/api/ab/personal")
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
        let body: serde_json::Value = resp.into_json().await.unwrap();
        assert!(body["guid"].as_str().is_some());
    }

    #[rocket::async_test]
    async fn test_ab_settings() {
        let client = test_client().await;
        let token = login_admin(&client).await;
        let resp = client
            .post("/api/ab/settings")
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
    }

    #[rocket::async_test]
    async fn test_ab_tag_lifecycle() {
        let client = test_client().await;
        let token = login_admin(&client).await;

        let resp = client
            .post("/api/ab/personal")
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .dispatch()
            .await;
        let body: serde_json::Value = resp.into_json().await.unwrap();
        let ab_guid = body["guid"].as_str().unwrap().to_string();

        let resp = client
            .post(format!("/api/ab/tag/add/{}", ab_guid))
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .body(r#"{"name":"test-tag","color":4278190335}"#)
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);

        let resp = client
            .put(format!("/api/ab/tag/update/{}", ab_guid))
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .body(r#"{"name":"test-tag","color":4294901760}"#)
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);

        let resp = client
            .put(format!("/api/ab/tag/rename/{}", ab_guid))
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .body(r#"{"old":"test-tag","new":"renamed-tag"}"#)
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);

        let resp = client
            .delete(format!("/api/ab/tag/{}", ab_guid))
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .body(r#"["renamed-tag"]"#)
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
    }

    #[rocket::async_test]
    async fn test_options_cors() {
        let client = test_client().await;
        let resp = client
            .options("/api/login")
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
        let cors = resp.headers().get_one("Access-Control-Allow-Origin");
        assert_eq!(cors, Some("*"));
    }

    #[rocket::async_test]
    async fn test_login_options() {
        let client = test_client().await;
        let resp = client
            .get("/api/login-options")
            .header(ContentType::JSON)
            .dispatch()
            .await;
        assert!(resp.status() == Status::Ok || resp.status() == Status::Unauthorized);
        if resp.status() == Status::Ok {
            let body: serde_json::Value = resp.into_json().await.unwrap();
            assert!(body.is_array());
        }
    }

    #[rocket::async_test]
    async fn test_strategies() {
        let client = test_client().await;
        let token = login_admin(&client).await;
        let resp = client
            .get("/api/strategies")
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
        let body: serde_json::Value = resp.into_json().await.unwrap();
        assert_eq!(body[0]["name"], "Default");
    }

    #[rocket::async_test]
    async fn test_ab_legacy_set() {
        let client = test_client().await;
        let token = login_admin(&client).await;
        let resp = client
            .post("/api/ab")
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .body(r#"{"data":"{\"tags\":[],\"peers\":[]}"}"#)
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
    }

    #[rocket::async_test]
    async fn test_ab_legacy_get() {
        let client = test_client().await;
        let token = login_admin(&client).await;
        let resp = client
            .get("/api/ab")
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
    }

    #[rocket::async_test]
    async fn test_ab_shared_profiles() {
        let client = test_client().await;
        let token = login_admin(&client).await;
        let resp = client
            .post("/api/ab/shared/profiles")
            .header(auth_header(&token))
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
    }

    #[rocket::async_test]
    async fn test_ab_peers_query() {
        let client = test_client().await;
        let token = login_admin(&client).await;

        let ab_resp = client
            .post("/api/ab/personal")
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .dispatch()
            .await;
        let body: serde_json::Value = ab_resp.into_json().await.unwrap();
        let ab_guid = body["guid"].as_str().unwrap();

        let resp = client
            .post(format!("/api/ab/peers?current=1&pageSize=10&ab={}", ab_guid))
            .header(auth_header(&token))
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
    }

    #[rocket::async_test]
    async fn test_ab_peer_crud() {
        let client = test_client().await;
        let token = login_admin(&client).await;

        let ab_resp = client
            .post("/api/ab/personal")
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .dispatch()
            .await;
        let body: serde_json::Value = ab_resp.into_json().await.unwrap();
        let ab_guid = body["guid"].as_str().unwrap().to_string();

        let resp = client
            .post(format!("/api/ab/peer/add/{}", ab_guid))
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .body(r#"{"id":"test-peer-1"}"#)
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);

        let resp = client
            .put(format!("/api/ab/peer/update/{}", ab_guid))
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .body(r#"{"id":"test-peer-1","alias":"Updated Peer","hostname":"testhost"}"#)
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);

        let resp = client
            .delete(format!("/api/ab/peer/{}", ab_guid))
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .body(r#"["test-peer-1"]"#)
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
    }

    #[rocket::async_test]
    async fn test_ab_tags_list() {
        let client = test_client().await;
        let token = login_admin(&client).await;

        let ab_resp = client
            .post("/api/ab/personal")
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .dispatch()
            .await;
        let body: serde_json::Value = ab_resp.into_json().await.unwrap();
        let ab_guid = body["guid"].as_str().unwrap();

        let resp = client
            .post(format!("/api/ab/tags/{}", ab_guid))
            .header(auth_header(&token))
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
    }

    #[rocket::async_test]
    async fn test_ab_rules_crud() {
        let client = test_client().await;
        let token = login_admin(&client).await;

        let ab_resp = client
            .post("/api/ab/personal")
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .dispatch()
            .await;
        let body: serde_json::Value = ab_resp.into_json().await.unwrap();
        let ab_guid = body["guid"].as_str().unwrap().to_string();

        let resp = client
            .get(format!("/api/ab/rules?current=1&pageSize=10&ab={}", ab_guid))
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);

        let resp = client
            .post("/api/ab/rule")
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .body(format!(r#"{{"guid":"{}","user":null,"group":null,"rule":3}}"#, ab_guid))
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);

        let rules_resp = client
            .get(format!("/api/ab/rules?current=1&pageSize=10&ab={}", ab_guid))
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .dispatch()
            .await;
        let rules_body: serde_json::Value = rules_resp.into_json().await.unwrap();
        if let Some(rules) = rules_body["data"].as_array() {
            if let Some(rule) = rules.first() {
                let rule_guid = rule["guid"].as_str().unwrap_or("");
                if !rule_guid.is_empty() {
                    let resp = client
                        .delete("/api/ab/rule")
                        .header(ContentType::JSON)
                        .header(auth_header(&token))
                        .body(format!(r#"{{"guid":"{}"}}"#, rule_guid))
                        .dispatch()
                        .await;
                    assert_eq!(resp.status(), Status::Ok);
                }
            }
        }
    }

    /// Create a non-admin user and log in; returns (token, user guid).
    async fn create_user_and_login(client: &Client, admin_token: &str, name: &str) -> (String, String) {
        let resp = client
            .post("/api/user")
            .header(ContentType::JSON)
            .header(auth_header(admin_token))
            .body(format!(r#"{{"name":"{name}","password":"pass","confirm-password":"pass","email":"{name}@example.org","is_admin":false,"group_name":"Default"}}"#))
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
        let token = oidc_token(client, name).await;
        let resp = client
            .get("/api/user-list?current=1&pageSize=100")
            .header(ContentType::JSON)
            .header(auth_header(admin_token))
            .dispatch()
            .await;
        let body: serde_json::Value = resp.into_json().await.unwrap();
        let guid = body["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|u| u["name"] == name)
            .unwrap()["guid"]
            .as_str()
            .unwrap()
            .to_string();
        (token, guid)
    }

    async fn personal_ab(client: &Client, token: &str) -> String {
        let resp = client
            .post("/api/ab/personal")
            .header(auth_header(token))
            .dispatch()
            .await;
        let body: serde_json::Value = resp.into_json().await.unwrap();
        body["guid"].as_str().unwrap().to_string()
    }

    async fn ab_call(
        client: &Client,
        token: &str,
        method: rocket::http::Method,
        uri: String,
        body: &str,
    ) -> Status {
        client
            .req(method, uri)
            .header(ContentType::JSON)
            .header(auth_header(token))
            .body(body.to_string())
            .dispatch()
            .await
            .status()
    }

    #[rocket::async_test]
    async fn test_ab_other_users_personal_ab_is_forbidden() {
        use rocket::http::Method::*;
        let client = test_client().await;
        let admin = login_admin(&client).await;
        let (owner, _) = create_user_and_login(&client, &admin, "abowner").await;
        let (other, _) = create_user_and_login(&client, &admin, "abother").await;
        let ab = personal_ab(&client, &owner).await;
        assert_eq!(ab_call(&client, &owner, Post, format!("/api/ab/peer/add/{ab}"), r#"{"id":"p1"}"#).await, Status::Ok);
        assert_eq!(ab_call(&client, &owner, Post, format!("/api/ab/tag/add/{ab}"), r#"{"name":"t1","color":1}"#).await, Status::Ok);

        let calls = [
            (Post, format!("/api/ab/peers?current=1&pageSize=10&ab={ab}"), ""),
            (Post, format!("/api/ab/tags/{ab}"), ""),
            (Get, format!("/api/ab/rules?current=1&pageSize=10&ab={ab}"), ""),
            (Post, format!("/api/ab/peer/add/{ab}"), r#"{"id":"intruder"}"#),
            (Put, format!("/api/ab/peer/update/{ab}"), r#"{"id":"p1","alias":"x"}"#),
            (Delete, format!("/api/ab/peer/{ab}"), r#"["p1"]"#),
            (Post, format!("/api/ab/tag/add/{ab}"), r#"{"name":"t2","color":1}"#),
            (Put, format!("/api/ab/tag/update/{ab}"), r#"{"name":"t1","color":2}"#),
            (Put, format!("/api/ab/tag/rename/{ab}"), r#"{"old":"t1","new":"t2"}"#),
            (Delete, format!("/api/ab/tag/{ab}"), r#"["t1"]"#),
        ];
        for (method, uri, body) in calls {
            assert_eq!(ab_call(&client, &other, method, uri.clone(), body).await, Status::Forbidden, "{method} {uri}");
        }
    }

    #[rocket::async_test]
    async fn test_ab_shared_access_follows_rules() {
        use rocket::http::Method::*;
        let client = test_client().await;
        let admin = login_admin(&client).await;
        let (user, user_guid) = create_user_and_login(&client, &admin, "abshareuser").await;
        let resp = client
            .post("/api/ab/shared/add")
            .header(ContentType::JSON)
            .header(auth_header(&admin))
            .body(r#"{"name":"acl-shared"}"#)
            .dispatch()
            .await;
        let body: serde_json::Value = resp.into_json().await.unwrap();
        let ab = body["data"][0]["guid"].as_str().unwrap().to_string();
        let peers = format!("/api/ab/peers?current=1&pageSize=10&ab={ab}");
        let add = format!("/api/ab/peer/add/{ab}");

        assert_eq!(ab_call(&client, &user, Post, peers.clone(), "").await, Status::Forbidden);

        let rule = |r: u32| format!(r#"{{"guid":"{ab}","user":"{user_guid}","rule":{r}}}"#);
        assert_eq!(ab_call(&client, &admin, Post, "/api/ab/rule".into(), &rule(1)).await, Status::Ok);
        assert_eq!(ab_call(&client, &user, Post, peers.clone(), "").await, Status::Ok);
        assert_eq!(ab_call(&client, &user, Post, add.clone(), r#"{"id":"ro"}"#).await, Status::Forbidden);

        assert_eq!(ab_call(&client, &admin, Post, "/api/ab/rule".into(), &rule(2)).await, Status::Ok);
        assert_eq!(ab_call(&client, &user, Post, add, r#"{"id":"rw"}"#).await, Status::Ok);
    }

    #[rocket::async_test]
    async fn test_ab_shared_profiles_report_granted_rule() {
        let client = test_client().await;
        let admin = login_admin(&client).await;
        let (user, user_guid) = create_user_and_login(&client, &admin, "abprofileuser").await;
        let resp = client
            .post("/api/ab/shared/add")
            .header(ContentType::JSON)
            .header(auth_header(&admin))
            .body(r#"{"name":"ro-shared"}"#)
            .dispatch()
            .await;
        let body: serde_json::Value = resp.into_json().await.unwrap();
        let ab = body["data"][0]["guid"].as_str().unwrap().to_string();
        let rule = format!(r#"{{"guid":"{ab}","user":"{user_guid}","rule":1}}"#);
        assert_eq!(ab_call(&client, &admin, rocket::http::Method::Post, "/api/ab/rule".into(), &rule).await, Status::Ok);

        let resp = client
            .post("/api/ab/shared/profiles")
            .header(auth_header(&user))
            .dispatch()
            .await;
        let body: serde_json::Value = resp.into_json().await.unwrap();
        let profile = body["data"].as_array().unwrap().iter().find(|p| p["guid"] == ab.as_str()).unwrap();
        assert_eq!(profile["rule"], 1);
    }

    #[rocket::async_test]
    async fn test_ab_shared_crud() {
        let client = test_client().await;
        let token = login_admin(&client).await;

        let resp = client
            .post("/api/ab/shared/add")
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .body(r#"{"name":"test-shared-ab"}"#)
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
        let body: serde_json::Value = resp.into_json().await.unwrap();
        let shared_guid = body["guid"].as_str().unwrap_or("").to_string();

        if !shared_guid.is_empty() {
            let resp = client
                .put("/api/ab/shared/update/profile")
                .header(ContentType::JSON)
                .header(auth_header(&token))
                .body(format!(r#"{{"guid":"{}","name":"renamed-shared-ab"}}"#, shared_guid))
                .dispatch()
                .await;
            assert_eq!(resp.status(), Status::Ok);

            let resp = client
                .delete("/api/ab/shared")
                .header(ContentType::JSON)
                .header(auth_header(&token))
                .body(format!(r#"["{}"]"#, shared_guid))
                .dispatch()
                .await;
            assert_eq!(resp.status(), Status::Ok);
        }
    }

    #[rocket::async_test]
    async fn test_user_enable_disable() {
        let client = test_client().await;
        let token = login_admin(&client).await;

        client
            .post("/api/user")
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .body(r#"{"name":"toggleuser","password":"pass","confirm-password":"pass","email":"toggle@example.com","is_admin":false,"group_name":"Default"}"#)
            .dispatch()
            .await;

        let list_resp = client
            .get("/api/user-list?current=1&pageSize=100")
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .dispatch()
            .await;
        let body: serde_json::Value = list_resp.into_json().await.unwrap();
        let users = body["data"].as_array().unwrap();
        let user = users.iter().find(|u| u["name"] == "toggleuser").unwrap();
        let guid = user["guid"].as_str().unwrap().to_string();

        let resp = client
            .post("/api/enable-users")
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .body(format!(r#"{{"rows":["{}"],"disable":true}}"#, guid))
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);

        let resp = client
            .post("/api/enable-users")
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .body(format!(r#"{{"rows":["{}"],"disable":false}}"#, guid))
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
    }

    #[rocket::async_test]
    async fn test_user_update() {
        let client = test_client().await;
        let token = login_admin(&client).await;

        client
            .post("/api/user")
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .body(r#"{"name":"updateuser","password":"pass","confirm-password":"pass","email":"upd@example.com","is_admin":false,"group_name":"Default"}"#)
            .dispatch()
            .await;

        let list_resp = client
            .get("/api/user-list?current=1&pageSize=100")
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .dispatch()
            .await;
        let body: serde_json::Value = list_resp.into_json().await.unwrap();
        let users = body["data"].as_array().unwrap();
        let user = users.iter().find(|u| u["name"] == "updateuser").unwrap();
        let guid = user["guid"].as_str().unwrap().to_string();

        let resp = client
            .put("/api/user")
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .body(format!(r#"{{"uuid":"{}","name":"updateduser","email":"new@example.com"}}"#, guid))
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
    }

    #[rocket::async_test]
    async fn test_users_client_endpoint() {
        let client = test_client().await;
        let token = login_admin(&client).await;
        let resp = client
            .get("/api/users?current=1&pageSize=10")
            .header(ContentType::JSON)
            .header(auth_header(&token))
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
        let body: serde_json::Value = resp.into_json().await.unwrap();
        assert_eq!(body["msg"], "success");
    }

    #[rocket::async_test]
    async fn test_oidc_auth_invalid_uuid() {
        let client = test_client().await;
        let resp = client
            .post("/api/oidc/auth")
            .header(ContentType::JSON)
            .body(r#"{"op":"test","id":"test","uuid":"not-base64!!!","deviceInfo":{"name":"t","os":"t","type":"t"}}"#)
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
        let body: serde_json::Value = resp.into_json().await.unwrap();
        assert_eq!(body["code"], "UUID_ERROR");
    }

    #[rocket::async_test]
    async fn test_oidc_auth_no_provider() {
        let client = test_client().await;
        let uuid_b64 = base64::prelude::BASE64_STANDARD.encode("test-uuid-value");
        let resp = client
            .post("/api/oidc/auth")
            .header(ContentType::JSON)
            .body(format!(
                r#"{{"op":"nonexistent","id":"test","uuid":"{}","deviceInfo":{{"name":"t","os":"t","type":"t"}}}}"#,
                uuid_b64
            ))
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
        let body: serde_json::Value = resp.into_json().await.unwrap();
        assert!(body["url"].as_str().unwrap().is_empty());
    }

    #[rocket::async_test]
    async fn test_oidc_callback_invalid_session() {
        let client = test_client().await;
        let resp = client
            .get("/api/oidc/callback?code=fake-code&state=fake-state")
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
        let body = resp.into_string().await.unwrap();
        assert!(body.contains("Login failed"));
    }

    #[rocket::async_test]
    async fn test_software_client_download_link_removed() {
        // The endpoint handed out presigned links into a third party's S3 bucket
        // using credentials baked into the binary; it no longer exists.
        let client = test_client().await;
        for key in ["osx", "w64", "ios"] {
            let resp = client
                .get(format!("/api/software/client-download-link/{key}"))
                .header(ContentType::JSON)
                .dispatch()
                .await;
            assert_eq!(resp.status(), Status::NotFound, "{key}");
        }
    }

    #[rocket::async_test]
    async fn test_software_version() {
        let client = test_client().await;
        let resp = client.get("/api/software/version/server").header(ContentType::JSON).dispatch().await;
        assert_eq!(resp.status(), Status::Unauthorized, "no session");
        let admin = login_admin(&client).await;
        let (user, _) = create_user_and_login(&client, &admin, "version_reader").await;
        let resp = client
            .get("/api/software/version/server")
            .header(ContentType::JSON)
            .header(auth_header(&user))
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Unauthorized, "not an admin");
        let resp = client
            .get("/api/software/version/server")
            .header(ContentType::JSON)
            .header(auth_header(&admin))
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
        let body: serde_json::Value = resp.into_json().await.unwrap();
        // There is no client release to report; the field is omitted.
        assert!(body.get("client").is_none(), "{body}");
    }

    #[rocket::async_test]
    async fn test_unused_routes_removed() {
        let client = test_client().await;
        for path in ["/api/software/releases/latest", "/api/software/releases/tag/1.2.3", "/api/software/download", "/api/oidc/settings"] {
            let resp = client.get(path).dispatch().await;
            assert_eq!(resp.status(), Status::NotFound, "{path}");
        }
    }

    #[rocket::async_test]
    async fn test_webconsole_index_redirect() {
        let client = test_client().await;
        let resp = client.get("/").dispatch().await;
        assert_eq!(resp.status(), Status::SeeOther);
    }

    #[rocket::async_test]
    async fn test_webconsole_index_html_redirect() {
        let client = test_client().await;
        let resp = client.get("/index.html").dispatch().await;
        assert_eq!(resp.status(), Status::SeeOther);
    }

    #[rocket::async_test]
    async fn test_favicon_redirect() {
        let client = test_client().await;
        let resp = client.get("/favicon.ico").dispatch().await;
        assert_eq!(resp.status(), Status::SeeOther);
    }

    #[rocket::async_test]
    async fn test_openapi_not_served() {
        let client = test_client().await;
        for path in ["/openapi.json", "/api/doc/index.html"] {
            let resp = client.get(path).dispatch().await;
            assert_eq!(resp.status(), Status::NotFound, "{path}");
        }
    }

    #[rocket::async_test]
    async fn test_webconsole_static_files() {
        let client = test_client().await;
        let resp = client.get("/ui/index.html").dispatch().await;
        // Returns the static file or fallback
        assert!(resp.status() == Status::Ok || resp.status() == Status::NotFound);
    }

    #[test]
    fn access_line_has_method_path_status_and_time() {
        assert_eq!(access_line("POST", "/api/heartbeat", 200, Duration::from_millis(7)).as_deref(), Some("POST /api/heartbeat 200 7ms"));
    }

    #[test]
    fn access_line_skips_probes() {
        assert_eq!(access_line("GET", "/readyz", 200, Duration::ZERO), None);
        assert_eq!(access_line("GET", "/livez", 200, Duration::ZERO), None);
    }
}
