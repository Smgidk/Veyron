mod session;

use axum::{
    extract::{ConnectInfo, Query, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use tower_http::cors::{AllowOrigin, CorsLayer};

use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use rand_core::OsRng;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};

use std::{
    collections::{HashMap, VecDeque},
    env,
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    net::TcpListener,
    sync::Mutex as AsyncMutex,
    time::sleep,
};

const SERVER_ADDRESS: &str = "127.0.0.1:3000";
const DATABASE_FILE: &str = "veyron_accounts.db";
const GITHUB_REPOSITORY: &str = "smgidk/Veyron";
const GITHUB_BRANCH: &str = "main";
const GITHUB_ACCOUNTS_PATH: &str = "ACCOUNTS.md";
const GITHUB_BACKUP_FILE: &str = "accounts.json";
const DEFAULT_GITHUB_API_BASE: &str = "https://api.github.com";
// Must match TERMS_VERSION in the browser client and the legal pages.
const CURRENT_TERMS_VERSION: &str = "2026-12-20";
const MIN_PASSWORD_CHARS: usize = 8;
const MAX_PASSWORD_CHARS: usize = 64;
const MIN_USERNAME_CHARS: usize = 3;
const MAX_USERNAME_CHARS: usize = 20;
// A repeat page load from the same IP within this window counts as another
// visit, but not as another visitor. This dedupe table is kept in memory only.
const VISITOR_DEDUPE_WINDOW_SECONDS: u64 = 12 * 60 * 60;
// Wait a little so busy moments are saved as one backup update, not one per visit.
const STATS_BACKUP_DELAY_SECONDS: u64 = 15;
// Keep the public user search dropdown small and cheap to query.
const USER_SEARCH_RESULT_LIMIT: usize = 8;

#[derive(Clone)]
struct AppState {
    database: Arc<Mutex<Connection>>,
    sync_lock: Arc<AsyncMutex<()>>,
    rate_limiter: Arc<Mutex<RateLimiter>>,
    visit_dedupe: Arc<Mutex<VisitDedupe>>,
    github: Arc<GitHubConfig>,
    session_secret: Arc<Vec<u8>>,
    admin_token: Option<Arc<String>>,
    public_sync_running: Arc<AtomicBool>,
    public_sync_dirty: Arc<AtomicBool>,
    stats_dirty: Arc<AtomicBool>,
    stats_backup_running: Arc<AtomicBool>,
}

#[derive(Clone)]
struct GitHubConfig {
    http: reqwest::Client,
    token: Option<String>,
    backup_repo: Option<String>,
    api_base: String,
}

impl GitHubConfig {
    fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }

    fn backup_repo(&self) -> Option<&str> {
        self.backup_repo.as_deref()
    }

    fn backup_enabled(&self) -> bool {
        self.token().is_some() && self.backup_repo().is_some()
    }

    async fn request(
        &self,
        token: &str,
        method: &str,
        url: &str,
        body: Option<&str>,
    ) -> Result<(u16, String), String> {
        let method = reqwest::Method::from_bytes(method.as_bytes())
            .map_err(|error| format!("Invalid GitHub HTTP method: {}", error))?;

        let mut request = self
            .http
            .request(method, url)
            .bearer_auth(token)
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28");

        if let Some(body) = body {
            request = request
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body.to_string());
        }

        let response = request.send().await.map_err(|error| {
            if error.is_timeout() {
                "GitHub request timed out.".to_string()
            } else {
                format!("Could not reach GitHub: {}", error)
            }
        })?;
        let status = response.status().as_u16();
        let body = response
            .text()
            .await
            .map_err(|error| format!("Could not read GitHub response: {}", error))?;

        Ok((status, body))
    }
}

#[derive(Debug, Deserialize)]
struct RegisterRequest {
    username: String,
    email: String,
    password: String,
    #[serde(default)]
    accepted_terms: bool,
    #[serde(default)]
    age_confirmed: bool,
    #[serde(default)]
    terms_version: String,
}

#[derive(Debug, Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
}

#[derive(Debug, Deserialize)]
struct DeleteAccountRequest {
    identifier: String,
}

#[derive(Debug, Serialize)]
struct AccountResponse {
    success: bool,
    message: String,
    username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user_id: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    session_token: Option<String>,
}

#[derive(Debug, Serialize)]
struct VisitResponse {
    success: bool,
    visitors: u64,
    visits: u64,
}

#[derive(Debug, Deserialize)]
struct UserSearchQuery {
    #[serde(default)]
    q: String,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
struct PublicUser {
    id: i64,
    username: String,
}

#[derive(Debug, Serialize)]
struct UserSearchResponse {
    success: bool,
    users: Vec<PublicUser>,
}

fn search_response(
    status: StatusCode,
    success: bool,
    users: Vec<PublicUser>,
) -> (StatusCode, Json<UserSearchResponse>) {
    (status, Json(UserSearchResponse { success, users }))
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
struct BackupStats {
    #[serde(default)]
    visitors: u64,
    #[serde(default)]
    visits: u64,
}

impl BackupStats {
    fn merged(self, other: BackupStats) -> BackupStats {
        BackupStats {
            visitors: self.visitors.max(other.visitors),
            visits: self.visits.max(other.visits),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct BackupAccount {
    id: i64,
    username: String,
    email: String,
    password_hash: String,
    #[serde(default)]
    terms_version: String,
    #[serde(default)]
    terms_accepted_at: i64,
    #[serde(default)]
    age_confirmed: bool,
    #[serde(default)]
    age_confirmed_at: i64,
}

#[derive(Debug, Serialize, Deserialize)]
struct BackupDocument {
    users: Vec<BackupAccount>,
    #[serde(default)]
    stats: BackupStats,
}

#[derive(Debug, Default)]
struct RemoteFile {
    content: Option<String>,
    sha: Option<String>,
}

#[derive(Default)]
struct RateLimiter {
    hits: HashMap<String, VecDeque<Instant>>,
}

impl RateLimiter {
    fn allow(&mut self, key: &str, limit: usize, window: Duration) -> bool {
        let now = Instant::now();
        let hits = self.hits.entry(key.to_string()).or_default();

        while let Some(oldest) = hits.front() {
            if now.duration_since(*oldest) >= window {
                hits.pop_front();
            } else {
                break;
            }
        }

        if hits.len() >= limit {
            return false;
        }

        hits.push_back(now);

        if self.hits.len() > 4096 {
            let longest_window = Duration::from_secs(3600);
            self.hits.retain(|_, entries| {
                entries
                    .back()
                    .map(|last| now.duration_since(*last) < longest_window)
                    .unwrap_or(false)
            });
        }

        true
    }
}

#[derive(Default)]
struct VisitDedupe {
    seen: HashMap<String, Instant>,
}

impl VisitDedupe {
    fn count_as_new_visitor(&mut self, ip: &str, now: Instant, window: Duration) -> bool {
        if self.seen.len() > 4096 {
            self.seen
                .retain(|_, first_seen| now.saturating_duration_since(*first_seen) < window);
        }

        if let Some(first_seen) = self.seen.get(ip) {
            if now.saturating_duration_since(*first_seen) < window {
                return false;
            }
        }

        self.seen.insert(ip.to_string(), now);
        true
    }
}

#[derive(Debug)]
enum InsertAccountError {
    Duplicate,
    Database(String),
}

#[tokio::main]
async fn main() {
    println!("=================================");
    println!("      VEYRON ACCOUNT SERVER");
    println!("=================================");
    println!();

    let database_file = env::var("VEYRON_DATABASE_FILE")
        .unwrap_or_else(|_| DATABASE_FILE.to_string());

    let session_secret = match load_session_secret() {
        Ok(secret) => secret,
        Err(error) => {
            eprintln!("{}", error);
            std::process::exit(1);
        }
    };

    let github = Arc::new(match load_github_config() {
        Ok(config) => config,
        Err(error) => {
            eprintln!("{}", error);
            std::process::exit(1);
        }
    });

    if production_like() && !github.backup_enabled() {
        eprintln!(
            "VEYRON_GITHUB_TOKEN and VEYRON_ACCOUNTS_BACKUP_REPO must both be set when PORT is set, so accounts survive restarts."
        );
        std::process::exit(1);
    }

    println!("Opening account database: {}", database_file);

    let connection = match Connection::open(&database_file) {
        Ok(connection) => connection,
        Err(error) => {
            eprintln!("Failed to open database:");
            eprintln!("{}", error);
            std::process::exit(1);
        }
    };

    if let Err(error) = prepare_database(&connection) {
        eprintln!("Failed to prepare account database:");
        eprintln!("{}", error);
        std::process::exit(1);
    }

    if let Err(error) = restore_accounts_backup(&connection, &github).await {
        eprintln!("Failed to restore account backup:");
        eprintln!("{}", error);
        std::process::exit(1);
    }

    println!("Database ready.");
    println!();

    let admin_token = env::var("VEYRON_ADMIN_TOKEN")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .map(Arc::new);

    let state = AppState {
        database: Arc::new(Mutex::new(connection)),
        sync_lock: Arc::new(AsyncMutex::new(())),
        rate_limiter: Arc::new(Mutex::new(RateLimiter::default())),
        visit_dedupe: Arc::new(Mutex::new(VisitDedupe::default())),
        github: Arc::clone(&github),
        session_secret: Arc::new(session_secret),
        admin_token,
        public_sync_running: Arc::new(AtomicBool::new(false)),
        public_sync_dirty: Arc::new(AtomicBool::new(false)),
        stats_dirty: Arc::new(AtomicBool::new(false)),
        stats_backup_running: Arc::new(AtomicBool::new(false)),
    };

    {
        let _startup_guard = state.sync_lock.lock().await;
        if state.github.backup_enabled() {
            if let Err(error) = sync_backup(
                &state.database,
                &state.github,
                None,
                "Reconcile Veyron account backup",
            )
            .await
            {
                eprintln!("Failed to reconcile account backup on startup: {}", error);
                std::process::exit(1);
            }
        }
        let _ = sync_public_document_after_change(&state).await;
    }

    let allowed_origins = load_allowed_origins();
    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::list(allowed_origins))
        .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
        .allow_headers([header::CONTENT_TYPE, header::AUTHORIZATION, header::ACCEPT]);

    let app = Router::new()
        .route("/health", get(health))
        .route("/register", post(register))
        .route("/login", post(login))
        .route("/visit", post(visit))
        .route("/users/search", get(search_users))
        .route("/admin/delete-account", post(delete_account))
        .layer(cors)
        .with_state(state.clone());

    let server_address = match env::var("PORT") {
        Ok(port) if !port.trim().is_empty() => format!("0.0.0.0:{}", port.trim()),
        _ => SERVER_ADDRESS.to_string(),
    };

    let address: SocketAddr = match server_address.parse() {
        Ok(address) => address,
        Err(error) => {
            eprintln!("Invalid server address:");
            eprintln!("{}", error);
            std::process::exit(1);
        }
    };

    println!("=================================");
    println!("      ACCOUNT SERVER ONLINE");
    println!("=================================");
    println!();
    println!("Server: http://{}", server_address);
    println!();
    println!("Endpoints:");
    println!("  GET  /health");
    println!("  POST /register");
    println!("  POST /login");
    println!("  POST /visit");
    println!("  GET  /users/search?q=...");
    if state.admin_token.is_some() {
        println!("  POST /admin/delete-account");
    }
    println!();
    println!("GitHub user document:");
    println!("  {}/{} on {}", GITHUB_REPOSITORY, GITHUB_ACCOUNTS_PATH, GITHUB_BRANCH);
    if state.github.token().is_some() {
        println!("  Auto-update token: loaded");
    } else {
        println!("  Auto-update token: MISSING - set VEYRON_GITHUB_TOKEN to enable it");
    }
    if state.github.backup_enabled() {
        println!(
            "  Account backup: enabled ({}/{})",
            state.github.backup_repo().unwrap_or(""),
            GITHUB_BACKUP_FILE
        );
    } else {
        println!("  Account backup: disabled (local database only)");
    }
    println!();
    println!("Waiting for Veyron clients...");
    println!();

    let listener = match TcpListener::bind(address).await {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("Could not start account server:");
            eprintln!("{}", error);
            std::process::exit(1);
        }
    };

    if let Err(error) = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    {
        eprintln!("Server stopped:");
        eprintln!("{}", error);
        std::process::exit(1);
    }
}

fn production_like() -> bool {
    env::var("PORT")
        .map(|port| !port.trim().is_empty())
        .unwrap_or(false)
}

fn load_session_secret() -> Result<Vec<u8>, String> {
    match env::var("VEYRON_SESSION_SECRET") {
        Ok(value) => {
            let trimmed = value.trim();
            if trimmed.len() < 32 {
                return Err("VEYRON_SESSION_SECRET must be at least 32 characters.".to_string());
            }
            Ok(trimmed.as_bytes().to_vec())
        }
        Err(_) => {
            if production_like() {
                Err("VEYRON_SESSION_SECRET must be set when PORT is set (at least 32 characters).".to_string())
            } else {
                eprintln!("WARNING: VEYRON_SESSION_SECRET is not set; using the local development secret.");
                Ok(session::DEV_SESSION_SECRET.as_bytes().to_vec())
            }
        }
    }
}

fn load_github_config() -> Result<GitHubConfig, String> {
    let token = env::var("VEYRON_GITHUB_TOKEN")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    let backup_repo = env::var("VEYRON_ACCOUNTS_BACKUP_REPO")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    let api_base = env::var("VEYRON_GITHUB_API_BASE")
        .ok()
        .map(|value| value.trim().trim_end_matches('/').to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| DEFAULT_GITHUB_API_BASE.to_string());

    let http = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(25))
        .user_agent("veyron-account-server")
        .build()
        .map_err(|error| format!("Could not create GitHub HTTP client: {}", error))?;

    Ok(GitHubConfig {
        http,
        token,
        backup_repo,
        api_base,
    })
}

fn load_allowed_origins() -> Vec<HeaderValue> {
    let raw = env::var("VEYRON_ALLOWED_ORIGINS").unwrap_or_else(|_| {
        "https://smgidk.github.io,http://127.0.0.1:8123,http://localhost:8123".to_string()
    });

    raw.split(',')
        .map(str::trim)
        .filter(|origin| !origin.is_empty())
        .filter_map(|origin| HeaderValue::from_str(origin).ok())
        .collect()
}

fn prepare_database(connection: &Connection) -> Result<(), String> {
    connection
        .execute_batch(
            "
            CREATE TABLE IF NOT EXISTS accounts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                email TEXT NOT NULL DEFAULT '',
                password_hash TEXT NOT NULL,
                terms_version TEXT NOT NULL DEFAULT '',
                terms_accepted_at INTEGER NOT NULL DEFAULT 0,
                age_confirmed INTEGER NOT NULL DEFAULT 0,
                age_confirmed_at INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS site_stats (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                visitors INTEGER NOT NULL DEFAULT 0,
                visits INTEGER NOT NULL DEFAULT 0
            );

            INSERT OR IGNORE INTO site_stats (id, visitors, visits) VALUES (1, 0, 0);
            ",
        )
        .map_err(|error| error.to_string())?;

    add_column_if_missing(connection, "email", "TEXT NOT NULL DEFAULT ''")
        .map_err(|error| error.to_string())?;
    add_column_if_missing(connection, "terms_version", "TEXT NOT NULL DEFAULT ''")
        .map_err(|error| error.to_string())?;
    add_column_if_missing(connection, "terms_accepted_at", "INTEGER NOT NULL DEFAULT 0")
        .map_err(|error| error.to_string())?;
    add_column_if_missing(connection, "age_confirmed", "INTEGER NOT NULL DEFAULT 0")
        .map_err(|error| error.to_string())?;
    add_column_if_missing(connection, "age_confirmed_at", "INTEGER NOT NULL DEFAULT 0")
        .map_err(|error| error.to_string())?;

    connection
        .execute(
            "UPDATE accounts SET email = lower(trim(email)) WHERE email <> lower(trim(email))",
            [],
        )
        .map_err(|error| format!("Failed to normalize email addresses: {}", error))?;

    connection
        .execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_accounts_email ON accounts(email) WHERE email <> ''",
            [],
        )
        .map_err(|error| format!("Failed to protect email addresses: {}", error))?;

    connection
        .execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_accounts_email_nocase ON accounts(email COLLATE NOCASE) WHERE email <> ''",
            [],
        )
        .map_err(|error| format!("Failed to protect email addresses case-insensitively: {}", error))?;

    connection
        .execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_accounts_username_nocase ON accounts(username COLLATE NOCASE)",
            [],
        )
        .map_err(|error| {
            format!(
                "Failed to protect usernames (existing accounts may differ only by uppercase/lowercase letters): {}",
                error
            )
        })?;

    Ok(())
}

fn add_column_if_missing(
    connection: &Connection,
    column: &str,
    definition: &str,
) -> Result<(), rusqlite::Error> {
    let exists = {
        let mut statement = connection.prepare("PRAGMA table_info(accounts)")?;
        let rows = statement.query_map([], |row| {
            let name: String = row.get(1)?;
            Ok(name)
        })?;

        let found = rows.filter_map(|row| row.ok()).any(|name| name == column);
        found
    };

    if exists {
        return Ok(());
    }

    connection.execute(
        &format!("ALTER TABLE accounts ADD COLUMN {} {}", column, definition),
        [],
    )?;

    Ok(())
}

async fn health() -> &'static str {
    "ok"
}

async fn visit(
    State(state): State<AppState>,
    ConnectInfo(socket_address): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> (StatusCode, Json<VisitResponse>) {
    let ip = client_ip(&headers, socket_address);
    let allowed = allow_request(
        &state,
        &[
            (format!("visit:ip:{}", ip), 30, 600),
            ("visit:global".to_string(), 300, 60),
        ],
    );
    if !allowed {
        return visit_response(StatusCode::TOO_MANY_REQUESTS, false, BackupStats::default());
    }

    let now = Instant::now();
    let window = Duration::from_secs(VISITOR_DEDUPE_WINDOW_SECONDS);
    let count_as_new_visitor = match state.visit_dedupe.lock() {
        Ok(mut dedupe) => dedupe.count_as_new_visitor(&ip, now, window),
        Err(poisoned) => poisoned
            .into_inner()
            .count_as_new_visitor(&ip, now, window),
    };

    let recorded = {
        let connection = match state.database.lock() {
            Ok(connection) => connection,
            Err(poisoned) => poisoned.into_inner(),
        };
        record_visit(&connection, count_as_new_visitor)
    };

    match recorded {
        Ok(stats) => {
            schedule_stats_backup(state.clone());
            visit_response(StatusCode::OK, true, stats)
        }
        Err(error) => {
            eprintln!("Could not record visit: {}", error);
            visit_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                false,
                BackupStats::default(),
            )
        }
    }
}

fn visit_response(
    status: StatusCode,
    success: bool,
    stats: BackupStats,
) -> (StatusCode, Json<VisitResponse>) {
    (
        status,
        Json(VisitResponse {
            success,
            visitors: stats.visitors,
            visits: stats.visits,
        }),
    )
}

async fn search_users(
    State(state): State<AppState>,
    ConnectInfo(socket_address): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<UserSearchQuery>,
) -> (StatusCode, Json<UserSearchResponse>) {
    let ip = client_ip(&headers, socket_address);
    let allowed = allow_request(
        &state,
        &[
            (format!("search:ip:{}", ip), 120, 600),
            ("search:global".to_string(), 600, 60),
        ],
    );
    if !allowed {
        return search_response(StatusCode::TOO_MANY_REQUESTS, false, Vec::new());
    }

    let query = query.q.trim();
    if query.is_empty() || query.chars().count() > MAX_USERNAME_CHARS {
        return search_response(StatusCode::OK, true, Vec::new());
    }

    let result = {
        let connection = match state.database.lock() {
            Ok(connection) => connection,
            Err(poisoned) => poisoned.into_inner(),
        };
        search_accounts(&connection, query, USER_SEARCH_RESULT_LIMIT)
    };

    match result {
        Ok(users) => search_response(StatusCode::OK, true, users),
        Err(error) => {
            eprintln!("Could not search accounts: {}", error);
            search_response(StatusCode::INTERNAL_SERVER_ERROR, false, Vec::new())
        }
    }
}

fn client_ip(headers: &HeaderMap, socket_address: SocketAddr) -> String {
    if let Some(value) = headers
        .get("x-forwarded-for")
        .and_then(|value| value.to_str().ok())
    {
        if let Some(first) = value
            .split(',')
            .map(str::trim)
            .find(|part| !part.is_empty())
        {
            return first.chars().take(64).collect();
        }
    }

    socket_address.ip().to_string()
}

fn allow_request(state: &AppState, keys: &[(String, usize, u64)]) -> bool {
    let mut limiter = match state.rate_limiter.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };

    for (key, limit, window_seconds) in keys {
        if !limiter.allow(key, *limit, Duration::from_secs(*window_seconds)) {
            return false;
        }
    }

    true
}

async fn register(
    State(state): State<AppState>,
    ConnectInfo(socket_address): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<RegisterRequest>,
) -> (StatusCode, Json<AccountResponse>) {
    let ip = client_ip(&headers, socket_address);
    let allowed = allow_request(
        &state,
        &[
            (format!("register:ip:{}", ip), 10, 600),
            ("register:global".to_string(), 120, 3600),
        ],
    );
    if !allowed {
        return error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many registration attempts. Please wait a few minutes and try again.",
        );
    }

    let username = request.username.trim().to_string();
    let email = request.email.trim().to_lowercase();
    let password = request.password;

    if let Err(message) = validate_username(&username) {
        return error_response(StatusCode::BAD_REQUEST, message);
    }

    if email.is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "Email cannot be empty.");
    }

    if let Err(message) = validate_email(&email) {
        return error_response(StatusCode::BAD_REQUEST, message);
    }

    if let Err(message) = validate_password(&password) {
        return error_response(StatusCode::BAD_REQUEST, message);
    }

    if !request.accepted_terms {
        return error_response(
            StatusCode::BAD_REQUEST,
            "Please agree to the Terms of Service and Privacy Policy.",
        );
    }

    if !request.age_confirmed {
        return error_response(
            StatusCode::BAD_REQUEST,
            "You must confirm that you are at least 16 years old.",
        );
    }

    if request.terms_version.trim() != CURRENT_TERMS_VERSION {
        return error_response(
            StatusCode::BAD_REQUEST,
            "The Terms of Service or Privacy Policy changed. Reload the game and try again.",
        );
    }

    let password_hash = match hash_password_async(password).await {
        Ok(hash) => hash,
        Err(error) => {
            eprintln!("Password hashing error: {}", error);
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Could not create account.",
            );
        }
    };

    let accepted_at = unix_timestamp();
    // Serialize database changes with GitHub backup/public-list syncs. This
    // also keeps a failed registration rollback from racing a new account.
    let _sync_guard = state.sync_lock.lock().await;
    let user_id = match insert_new_account(
        &state.database,
        &username,
        &email,
        &password_hash,
        CURRENT_TERMS_VERSION,
        accepted_at,
        true,
        accepted_at,
    ) {
        Ok(user_id) => user_id,
        Err(InsertAccountError::Duplicate) => {
            return error_response(
                StatusCode::CONFLICT,
                "Username or email is already taken.",
            );
        }
        Err(InsertAccountError::Database(error)) => {
            eprintln!("Database error: {}", error);
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Could not create account.",
            );
        }
    };

    if state.github.backup_enabled() {
        if let Err(error) = sync_backup(
            &state.database,
            &state.github,
            None,
            "Update Veyron account backup",
        )
        .await
        {
            eprintln!(
                "Could not save backup for new account {} (#{}): {}",
                username, user_id, error
            );
            if let Err(rollback_error) = delete_account_by_id(&state.database, user_id) {
                eprintln!(
                    "Could not roll back account {} (#{}) after backup failure: {}",
                    username, user_id, rollback_error
                );
            }
            return error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "Could not save your account right now. Nothing was created; please try again.",
            );
        }
    }

    let public_list_updated = sync_public_document_after_change(&state).await;

    let session_token = match session::issue_session_token(&state.session_secret, user_id, &username) {
        Ok(token) => token,
        Err(error) => {
            eprintln!("Could not create session token: {}", error);
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Account created, but login could not start. Please log in.",
            );
        }
    };

    println!("New account registered: {} (#{})", username, user_id);

    let message = if public_list_updated {
        "Account created successfully."
    } else {
        "Account created successfully. The public user list is temporarily delayed and will update automatically."
    };

    response(
        StatusCode::OK,
        true,
        message,
        Some(username),
        Some(email),
        Some(user_id),
        Some(session_token),
    )
}

async fn login(
    State(state): State<AppState>,
    ConnectInfo(socket_address): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<LoginRequest>,
) -> (StatusCode, Json<AccountResponse>) {
    let ip = client_ip(&headers, socket_address);
    let identifier = request.username.trim().to_string();
    let lookup_key: String = identifier.to_lowercase().chars().take(254).collect();
    let allowed = allow_request(
        &state,
        &[
            (format!("login:ip:{}", ip), 30, 300),
            (format!("login:account:{}", lookup_key), 10, 300),
            ("login:global".to_string(), 600, 300),
        ],
    );
    if !allowed {
        return error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many login attempts. Please wait a few minutes and try again.",
        );
    }

    let password = request.password;

    if identifier.is_empty() || password.is_empty() {
        return error_response(
            StatusCode::BAD_REQUEST,
            "Username and password are required.",
        );
    }

    if identifier.chars().count() > 254 || password.len() > 256 {
        return error_response(
            StatusCode::UNAUTHORIZED,
            "Invalid username or password.",
        );
    }

    let account: Result<BackupAccount, rusqlite::Error> = {
        let database = match state.database.lock() {
            Ok(database) => database,
            Err(_) => {
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Database error.",
                );
            }
        };

        if identifier.contains('@') {
            let email = identifier.to_lowercase();
            database.query_row(
                "SELECT id, username, email, password_hash, terms_version, terms_accepted_at, age_confirmed, age_confirmed_at
                 FROM accounts
                 WHERE email <> '' AND email = ?1",
                params![email],
                backup_account_from_row,
            )
        } else {
            database.query_row(
                "SELECT id, username, email, password_hash, terms_version, terms_accepted_at, age_confirmed, age_confirmed_at
                 FROM accounts
                 WHERE username COLLATE NOCASE = ?1",
                params![identifier],
                backup_account_from_row,
            )
        }
    };

    let account = match account {
        Ok(account) => account,
        Err(rusqlite::Error::QueryReturnedNoRows) => {
            return error_response(
                StatusCode::UNAUTHORIZED,
                "Invalid username or password.",
            );
        }
        Err(error) => {
            eprintln!("Database error: {}", error);
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Database error.",
            );
        }
    };

    match verify_password_async(password, account.password_hash.clone()).await {
        Ok(true) => {
            let session_token = match session::issue_session_token(
                &state.session_secret,
                account.id,
                &account.username,
            ) {
                Ok(token) => token,
                Err(error) => {
                    eprintln!("Could not create session token: {}", error);
                    return error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Could not start login session.",
                    );
                }
            };

            println!("Successful login: {} (#{})", account.username, account.id);

            response(
                StatusCode::OK,
                true,
                "Login successful.",
                Some(account.username),
                Some(account.email),
                Some(account.id),
                Some(session_token),
            )
        }
        Ok(false) => error_response(
            StatusCode::UNAUTHORIZED,
            "Invalid username or password.",
        ),
        Err(error) => {
            eprintln!("Password verification error: {}", error);
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Could not verify password.",
            )
        }
    }
}

async fn delete_account(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<DeleteAccountRequest>,
) -> (StatusCode, Json<AccountResponse>) {
    let Some(expected_token) = state.admin_token.as_ref() else {
        return error_response(StatusCode::NOT_FOUND, "Not found.");
    };

    let provided_token = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .unwrap_or("");

    if !constant_time_eq(provided_token.as_bytes(), expected_token.as_bytes()) {
        return error_response(StatusCode::UNAUTHORIZED, "Unauthorized.");
    }

    let identifier = request.identifier.trim().to_string();
    if identifier.is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "Account identifier is required.");
    }

    // Serialize with registrations and public-list syncs so a failed backup
    // deletion can always restore the account without a username collision.
    let _sync_guard = state.sync_lock.lock().await;

    let account = match find_account(&state.database, &identifier) {
        Ok(Some(account)) => account,
        Ok(None) => return error_response(StatusCode::NOT_FOUND, "Account not found."),
        Err(error) => {
            eprintln!("Database error: {}", error);
            return error_response(StatusCode::INTERNAL_SERVER_ERROR, "Database error.");
        }
    };

    if let Err(error) = delete_account_by_id(&state.database, account.id) {
        eprintln!("Could not delete account #{}: {}", account.id, error);
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Could not delete account.",
        );
    }

    if state.github.backup_enabled() {
        if let Err(error) = sync_backup(
            &state.database,
            &state.github,
            Some(account.id),
            "Delete Veyron account from backup",
        )
        .await
        {
            eprintln!(
                "Could not update backup while deleting account #{}: {}",
                account.id, error
            );
            if let Err(rollback_error) = insert_account_exact(&state.database, &account) {
                eprintln!(
                    "CRITICAL: could not restore account #{} after failed backup deletion: {}",
                    account.id, rollback_error
                );
            }
            return error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "Could not update the account backup; the account was not deleted.",
            );
        }
    }

    let public_list_updated = sync_public_document_after_change(&state).await;
    println!("Deleted account: {} (#{})", account.username, account.id);

    let message = if public_list_updated {
        "Account deleted."
    } else {
        "Account deleted. The public user list is temporarily delayed and will update automatically."
    };

    response(
        StatusCode::OK,
        true,
        message,
        Some(account.username),
        Some(account.email),
        Some(account.id),
        None,
    )
}

fn unix_timestamp() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

fn validate_username(username: &str) -> Result<(), &'static str> {
    let length = username.chars().count();

    if !(MIN_USERNAME_CHARS..=MAX_USERNAME_CHARS).contains(&length) {
        return Err("Username must be between 3 and 20 characters.");
    }

    if !username
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || character == '_')
    {
        return Err("Username can only contain letters, numbers, and underscores.");
    }

    Ok(())
}

fn validate_email(email: &str) -> Result<(), &'static str> {
    if email.is_empty() || email.len() > 254 || email.chars().any(|character| character.is_control()) {
        return Err("Enter a valid email address.");
    }

    let mut parts = email.split('@');
    let local = parts.next().unwrap_or_default();
    let domain = parts.next().unwrap_or_default();

    if parts.next().is_some() || local.is_empty() || domain.is_empty() {
        return Err("Enter a valid email address.");
    }

    if local.len() > 64 || local.starts_with('.') || local.ends_with('.') || local.contains("..") {
        return Err("Enter a valid email address.");
    }

    let local_valid = local.chars().all(|character| {
        character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-' | '+')
    });

    if !local_valid {
        return Err("Enter a valid email address.");
    }

    if domain.len() > 253 || !domain.contains('.') || domain.contains("..") {
        return Err("Enter a valid email address.");
    }

    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return Err("Enter a valid email address.");
    }

    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || character == '-')
        {
            return Err("Enter a valid email address.");
        }
    }

    let top_level = labels.last().copied().unwrap_or_default();
    if top_level.len() < 2 || !top_level.chars().all(|character| character.is_ascii_alphabetic()) {
        return Err("Enter a valid email address.");
    }

    Ok(())
}

fn validate_password(password: &str) -> Result<(), &'static str> {
    let length = password.chars().count();

    if length < MIN_PASSWORD_CHARS {
        return Err("Password must be at least 8 characters.");
    }

    if length > MAX_PASSWORD_CHARS {
        return Err("Password must be 64 characters or less.");
    }

    Ok(())
}

async fn hash_password_async(password: String) -> Result<String, String> {
    tokio::task::spawn_blocking(move || hash_password(&password))
        .await
        .map_err(|error| error.to_string())?
}

fn hash_password(password: &str) -> Result<String, String> {
    let salt = SaltString::generate(&mut OsRng);

    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|error| error.to_string())
}

async fn verify_password_async(password: String, password_hash: String) -> Result<bool, String> {
    tokio::task::spawn_blocking(move || verify_password(&password, &password_hash))
        .await
        .map_err(|error| error.to_string())?
}

fn verify_password(password: &str, password_hash: &str) -> Result<bool, String> {
    let parsed_hash = PasswordHash::new(password_hash).map_err(|error| error.to_string())?;

    match Argon2::default().verify_password(password.as_bytes(), &parsed_hash) {
        Ok(()) => Ok(true),
        Err(argon2::password_hash::Error::Password) => Ok(false),
        Err(error) => Err(error.to_string()),
    }
}

fn backup_account_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<BackupAccount> {
    Ok(BackupAccount {
        id: row.get(0)?,
        username: row.get(1)?,
        email: row.get(2)?,
        password_hash: row.get(3)?,
        terms_version: row.get(4)?,
        terms_accepted_at: row.get(5)?,
        age_confirmed: row.get::<_, i64>(6)? != 0,
        age_confirmed_at: row.get(7)?,
    })
}

fn collect_accounts(connection: &Connection) -> Result<Vec<BackupAccount>, String> {
    let mut statement = connection
        .prepare(
            "SELECT id, username, email, password_hash, terms_version, terms_accepted_at, age_confirmed, age_confirmed_at
             FROM accounts ORDER BY id",
        )
        .map_err(|error| error.to_string())?;

    let rows = statement
        .query_map([], backup_account_from_row)
        .map_err(|error| error.to_string())?;

    let mut accounts = Vec::new();
    for row in rows {
        accounts.push(row.map_err(|error| error.to_string())?);
    }

    Ok(accounts)
}

fn collect_accounts_locked(database: &Mutex<Connection>) -> Result<Vec<BackupAccount>, String> {
    let connection = database
        .lock()
        .map_err(|_| "database lock failed".to_string())?;
    collect_accounts(&connection)
}

fn read_site_stats(connection: &Connection) -> Result<BackupStats, String> {
    connection
        .query_row(
            "SELECT visitors, visits FROM site_stats WHERE id = 1",
            [],
            |row| {
                let visitors: i64 = row.get(0)?;
                let visits: i64 = row.get(1)?;
                Ok(BackupStats {
                    visitors: visitors.max(0) as u64,
                    visits: visits.max(0) as u64,
                })
            },
        )
        .map_err(|error| error.to_string())
}

fn record_visit(connection: &Connection, count_as_new_visitor: bool) -> Result<BackupStats, String> {
    let sql = if count_as_new_visitor {
        "UPDATE site_stats SET visitors = visitors + 1, visits = visits + 1 WHERE id = 1"
    } else {
        "UPDATE site_stats SET visits = visits + 1 WHERE id = 1"
    };

    connection
        .execute(sql, [])
        .map_err(|error| error.to_string())?;
    read_site_stats(connection)
}

fn merge_remote_stats(connection: &Connection, remote: &BackupStats) -> Result<BackupStats, String> {
    let local = read_site_stats(connection)?;
    let merged = local.merged(*remote);
    connection
        .execute(
            "UPDATE site_stats SET visitors = ?1, visits = ?2 WHERE id = 1",
            params![
                i64::try_from(merged.visitors).unwrap_or(i64::MAX),
                i64::try_from(merged.visits).unwrap_or(i64::MAX)
            ],
        )
        .map_err(|error| error.to_string())?;
    Ok(merged)
}

#[allow(clippy::too_many_arguments)]
fn insert_new_account(
    database: &Mutex<Connection>,
    username: &str,
    email: &str,
    password_hash: &str,
    terms_version: &str,
    terms_accepted_at: i64,
    age_confirmed: bool,
    age_confirmed_at: i64,
) -> Result<i64, InsertAccountError> {
    let connection = database
        .lock()
        .map_err(|_| InsertAccountError::Database("database lock failed".to_string()))?;

    match connection.execute(
        "INSERT INTO accounts (username, email, password_hash, terms_version, terms_accepted_at, age_confirmed, age_confirmed_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            username,
            email,
            password_hash,
            terms_version,
            terms_accepted_at,
            if age_confirmed { 1 } else { 0 },
            age_confirmed_at
        ],
    ) {
        Ok(_) => Ok(connection.last_insert_rowid()),
        Err(error) => {
            let error_text = error.to_string();
            if error_text.contains("UNIQUE") {
                Err(InsertAccountError::Duplicate)
            } else {
                Err(InsertAccountError::Database(error_text))
            }
        }
    }
}

fn insert_account_exact(database: &Mutex<Connection>, account: &BackupAccount) -> Result<(), String> {
    let connection = database
        .lock()
        .map_err(|_| "database lock failed".to_string())?;

    connection
        .execute(
            "INSERT INTO accounts (id, username, email, password_hash, terms_version, terms_accepted_at, age_confirmed, age_confirmed_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                account.id,
                account.username,
                account.email,
                account.password_hash,
                account.terms_version,
                account.terms_accepted_at,
                if account.age_confirmed { 1 } else { 0 },
                account.age_confirmed_at
            ],
        )
        .map_err(|error| error.to_string())?;

    Ok(())
}

fn delete_account_by_id(database: &Mutex<Connection>, account_id: i64) -> Result<(), String> {
    let connection = database
        .lock()
        .map_err(|_| "database lock failed".to_string())?;

    connection
        .execute("DELETE FROM accounts WHERE id = ?1", params![account_id])
        .map_err(|error| error.to_string())?;

    Ok(())
}

fn find_account(database: &Mutex<Connection>, identifier: &str) -> Result<Option<BackupAccount>, String> {
    let connection = database
        .lock()
        .map_err(|_| "database lock failed".to_string())?;

    let result = if identifier.contains('@') {
        connection.query_row(
            "SELECT id, username, email, password_hash, terms_version, terms_accepted_at, age_confirmed, age_confirmed_at
             FROM accounts
             WHERE email <> '' AND email = ?1",
            params![identifier.to_lowercase()],
            backup_account_from_row,
        )
    } else {
        connection.query_row(
            "SELECT id, username, email, password_hash, terms_version, terms_accepted_at, age_confirmed, age_confirmed_at
             FROM accounts
             WHERE username COLLATE NOCASE = ?1",
            params![identifier],
            backup_account_from_row,
        )
    };

    match result {
        Ok(account) => Ok(Some(account)),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(error) => Err(error.to_string()),
    }
}

fn escape_like_pattern(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());

    for character in text.chars() {
        if matches!(character, '\\' | '%' | '_') {
            escaped.push('\\');
        }
        escaped.push(character);
    }

    escaped
}

fn search_accounts(
    connection: &Connection,
    query: &str,
    limit: usize,
) -> Result<Vec<PublicUser>, String> {
    let escaped = escape_like_pattern(query);
    let prefix_pattern = format!("{}%", escaped);
    let contains_pattern = format!("%{}%", escaped);
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);

    let mut statement = connection
        .prepare(
            "SELECT id, username
             FROM accounts
             WHERE username LIKE ?1 ESCAPE '\\'
             ORDER BY CASE WHEN username LIKE ?2 ESCAPE '\\' THEN 0 ELSE 1 END,
                      username COLLATE NOCASE
             LIMIT ?3",
        )
        .map_err(|error| error.to_string())?;

    let rows = statement
        .query_map(params![contains_pattern, prefix_pattern, limit], |row| {
            Ok(PublicUser {
                id: row.get(0)?,
                username: row.get(1)?,
            })
        })
        .map_err(|error| error.to_string())?;

    let mut users = Vec::new();
    for row in rows {
        users.push(row.map_err(|error| error.to_string())?);
    }

    Ok(users)
}

fn merge_remote_accounts(
    connection: &Connection,
    remote_accounts: &[BackupAccount],
    excluded_id: Option<i64>,
) -> Result<usize, String> {
    let mut added = 0;

    for account in remote_accounts {
        if Some(account.id) == excluded_id {
            continue;
        }

        let id_exists: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM accounts WHERE id = ?1",
                params![account.id],
                |row| row.get(0),
            )
            .map_err(|error| error.to_string())?;

        if id_exists > 0 {
            continue;
        }

        let email = account.email.trim().to_lowercase();
        let conflict: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM accounts
                 WHERE username COLLATE NOCASE = ?1
                    OR (email <> '' AND email = ?2)",
                params![account.username.trim(), email],
                |row| row.get(0),
            )
            .map_err(|error| error.to_string())?;

        if conflict > 0 {
            eprintln!(
                "Skipped backup account #{} ({}) because its username or email conflicts with a local account.",
                account.id, account.username
            );
            continue;
        }

        connection
            .execute(
                "INSERT INTO accounts (id, username, email, password_hash, terms_version, terms_accepted_at, age_confirmed, age_confirmed_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    account.id,
                    account.username.trim(),
                    email,
                    account.password_hash,
                    account.terms_version,
                    account.terms_accepted_at,
                    if account.age_confirmed { 1 } else { 0 },
                    account.age_confirmed_at
                ],
            )
            .map_err(|error| error.to_string())?;

        added += 1;
    }

    Ok(added)
}

fn github_authorized(config: &GitHubConfig) -> Option<(&str, &str)> {
    Some((config.token()?, config.backup_repo()?))
}

async fn restore_accounts_backup(
    connection: &Connection,
    github: &GitHubConfig,
) -> Result<(), String> {
    let Some((token, repository)) = github_authorized(github) else {
        println!("Account backup: disabled (set VEYRON_ACCOUNTS_BACKUP_REPO and VEYRON_GITHUB_TOKEN to enable).");
        return Ok(());
    };

    println!("Restoring account backup from {}/{}", repository, GITHUB_BACKUP_FILE);

    let remote = read_github_file(github, token, repository, GITHUB_BACKUP_FILE).await?;

    match remote.content {
        Some(content) => {
            let document: BackupDocument = serde_json::from_str(&content)
                .map_err(|error| format!("Could not read account backup: {}", error))?;

            let before = collect_accounts(connection)?.len();
            let added = merge_remote_accounts(connection, &document.users, None)?;
            let stats = merge_remote_stats(connection, &document.stats)?;
            let after = collect_accounts(connection)?.len();

            if before == 0 {
                println!(
                    "Account backup restored ({} accounts, {} visitors, {} visits).",
                    after, stats.visitors, stats.visits
                );
            } else if added > 0 {
                println!("Merged {} accounts from backup.", added);
            } else {
                println!("Local accounts already match the backup.");
            }
        }
        None => {
            println!("Account backup is missing; creating it.");
            let accounts = collect_accounts(connection)?;
            let stats = read_site_stats(connection)?;
            upload_backup_snapshot(
                github,
                token,
                repository,
                &accounts,
                &stats,
                None,
                "Create Veyron account backup",
            )
            .await
            .map_err(|error| match error {
                UploadError::Conflict => "GitHub backup conflicted while creating it.".to_string(),
                UploadError::Other(message) => message,
            })?;
            println!("Account backup created.");
        }
    }

    Ok(())
}

async fn sync_backup(
    database: &Mutex<Connection>,
    github: &GitHubConfig,
    excluded_id: Option<i64>,
    commit_message: &str,
) -> Result<(), String> {
    let Some((token, repository)) = github_authorized(github) else {
        return Ok(());
    };

    for attempt in 0..5 {
        let remote = read_github_file(github, token, repository, GITHUB_BACKUP_FILE).await?;
        let remote_document = parse_backup_content(remote.content.as_deref())?;
        let remote_accounts = remote_document.users;
        let remote_stats = remote_document.stats;

        let (added, merged_stats) = {
            let connection = database
                .lock()
                .map_err(|_| "database lock failed".to_string())?;
            let added = merge_remote_accounts(&connection, &remote_accounts, excluded_id)?;
            let merged_stats = merge_remote_stats(&connection, &remote_stats)?;
            (added, merged_stats)
        };

        if added > 0 {
            println!("Merged {} account(s) from backup.", added);
        }

        let local_accounts = collect_accounts_locked(database)?;
        let local_stats = merged_stats;
        let remote_has_excluded = excluded_id
            .map(|id| remote_accounts.iter().any(|account| account.id == id))
            .unwrap_or(false);

        let mut remote_filtered: Vec<BackupAccount> = remote_accounts
            .iter()
            .filter(|account| Some(account.id) != excluded_id)
            .cloned()
            .collect();
        let mut local_sorted = local_accounts.clone();
        remote_filtered.sort_by_key(|account| account.id);
        local_sorted.sort_by_key(|account| account.id);

        if !remote_has_excluded && remote_filtered == local_sorted && remote_stats == local_stats {
            return Ok(());
        }

        match upload_backup_snapshot(
            github,
            token,
            repository,
            &local_accounts,
            &local_stats,
            remote.sha.as_deref(),
            commit_message,
        )
        .await
        {
            Ok(()) => return Ok(()),
            Err(UploadError::Conflict) => {
                if attempt == 4 {
                    return Err("GitHub backup changed repeatedly while saving. Please try again.".to_string());
                }
                println!("Backup changed on GitHub; merging latest backup and retrying.");
            }
            Err(UploadError::Other(error)) => return Err(error),
        }
    }

    Err("Could not update GitHub backup.".to_string())
}

fn schedule_stats_backup(state: AppState) {
    state.stats_dirty.store(true, Ordering::Release);
    if !state.github.backup_enabled() {
        return;
    }
    if state.stats_backup_running.swap(true, Ordering::AcqRel) {
        return;
    }

    tokio::spawn(async move {
        let mut delay_seconds = STATS_BACKUP_DELAY_SECONDS;

        loop {
            sleep(Duration::from_secs(delay_seconds)).await;

            // Clear the dirty flag before uploading so visits that happen during
            // the upload schedule another save instead of getting lost.
            if !state.stats_dirty.swap(false, Ordering::AcqRel) {
                state.stats_backup_running.store(false, Ordering::Release);
                if !state.stats_dirty.load(Ordering::Acquire)
                    || state.stats_backup_running.swap(true, Ordering::AcqRel)
                {
                    return;
                }
                continue;
            }

            let result = {
                let _guard = state.sync_lock.lock().await;
                sync_backup(
                    &state.database,
                    &state.github,
                    None,
                    "Update Veyron visitor stats",
                )
                .await
            };

            match result {
                Ok(()) => {
                    delay_seconds = STATS_BACKUP_DELAY_SECONDS;
                    if !state.stats_dirty.load(Ordering::Acquire) {
                        state.stats_backup_running.store(false, Ordering::Release);
                        if !state.stats_dirty.load(Ordering::Acquire)
                            || state.stats_backup_running.swap(true, Ordering::AcqRel)
                        {
                            return;
                        }
                    }
                }
                Err(error) => {
                    eprintln!("Visitor stats backup failed: {}", error);
                    state.stats_dirty.store(true, Ordering::Release);
                    delay_seconds = (delay_seconds * 2).min(300);
                }
            }
        }
    });
}

fn parse_backup_content(content: Option<&str>) -> Result<BackupDocument, String> {
    match content {
        Some(content) if !content.trim().is_empty() => serde_json::from_str(content)
            .map_err(|error| format!("Could not read account backup: {}", error)),
        _ => Ok(BackupDocument {
            users: Vec::new(),
            stats: BackupStats::default(),
        }),
    }
}

enum UploadError {
    Conflict,
    Other(String),
}

async fn upload_backup_snapshot(
    github: &GitHubConfig,
    token: &str,
    repository: &str,
    accounts: &[BackupAccount],
    stats: &BackupStats,
    sha: Option<&str>,
    commit_message: &str,
) -> Result<(), UploadError> {
    let document = BackupDocument {
        users: accounts.to_vec(),
        stats: *stats,
    };
    let content = serde_json::to_string_pretty(&document)
        .map_err(|error| UploadError::Other(error.to_string()))?;

    let mut payload = serde_json::json!({
        "message": commit_message,
        "content": STANDARD.encode(content),
        "branch": GITHUB_BRANCH,
    });

    if let Some(sha) = sha {
        payload["sha"] = serde_json::json!(sha);
    }

    let url = format!(
        "{}/repos/{}/contents/{}",
        github.api_base, repository, GITHUB_BACKUP_FILE
    );
    let body = serde_json::to_string(&payload).map_err(|error| UploadError::Other(error.to_string()))?;
    let (status, response) = github
        .request(token, "PUT", &url, Some(&body))
        .await
        .map_err(UploadError::Other)?;

    if (200..300).contains(&status) {
        return Ok(());
    }

    if status == 409 || status == 422 {
        return Err(UploadError::Conflict);
    }

    Err(UploadError::Other(format!(
        "GitHub returned {} while updating backup: {}",
        status,
        short_body(&response)
    )))
}

async fn sync_public_document(
    database: &Mutex<Connection>,
    github: &GitHubConfig,
) -> Result<(), String> {
    let Some(token) = github.token() else {
        return Err("VEYRON_GITHUB_TOKEN is not set.".to_string());
    };

    for attempt in 0..5 {
        let accounts = collect_accounts_locked(database)?;
        let desired = build_accounts_document(&accounts);
        let remote = read_github_file(github, token, GITHUB_REPOSITORY, GITHUB_ACCOUNTS_PATH).await?;

        if remote.content.as_deref() == Some(desired.as_str()) {
            return Ok(());
        }

        let mut payload = serde_json::json!({
            "message": "Update Veyron account list",
            "content": STANDARD.encode(&desired),
            "branch": GITHUB_BRANCH,
        });

        if let Some(sha) = remote.sha.as_deref() {
            payload["sha"] = serde_json::json!(sha);
        }

        let url = format!(
            "{}/repos/{}/contents/{}",
            github.api_base, GITHUB_REPOSITORY, GITHUB_ACCOUNTS_PATH
        );
        let body = serde_json::to_string(&payload).map_err(|error| error.to_string())?;
        let (status, response) = github.request(token, "PUT", &url, Some(&body)).await?;

        if (200..300).contains(&status) {
            println!("Updated {}/{}", GITHUB_REPOSITORY, GITHUB_ACCOUNTS_PATH);
            return Ok(());
        }

        if status == 409 || status == 422 {
            if attempt < 4 {
                continue;
            }
            return Err("GitHub account list changed repeatedly while updating.".to_string());
        }

        return Err(format!(
            "GitHub returned {} while updating {}: {}",
            status,
            GITHUB_ACCOUNTS_PATH,
            short_body(&response)
        ));
    }

    Err("Could not update GitHub account list.".to_string())
}

async fn sync_public_document_after_change(state: &AppState) -> bool {
    if state.github.token().is_none() {
        return true;
    }

    match sync_public_document(&state.database, &state.github).await {
        Ok(()) => true,
        Err(error) => {
            eprintln!("Could not update {}: {}", GITHUB_ACCOUNTS_PATH, error);
            schedule_document_sync_retry(state.clone());
            false
        }
    }
}

fn schedule_document_sync_retry(state: AppState) {
    // Remember that the public list needs another update even if a retry
    // worker is already running, so no account change is skipped.
    state.public_sync_dirty.store(true, Ordering::Release);
    if state.public_sync_running.swap(true, Ordering::AcqRel) {
        return;
    }

    tokio::spawn(async move {
        let mut delay_seconds = 2u64;

        loop {
            state.public_sync_dirty.store(false, Ordering::Release);

            let result = {
                let _guard = state.sync_lock.lock().await;
                sync_public_document(&state.database, &state.github).await
            };

            match result {
                Ok(()) => {
                    delay_seconds = 2;
                    if !state.public_sync_dirty.load(Ordering::Acquire) {
                        state.public_sync_running.store(false, Ordering::Release);
                        if !state.public_sync_dirty.load(Ordering::Acquire)
                            || state.public_sync_running.swap(true, Ordering::AcqRel)
                        {
                            return;
                        }
                    }
                }
                Err(error) => {
                    eprintln!(
                        "Public account list sync retry failed: {}",
                        error
                    );
                    sleep(Duration::from_secs(delay_seconds)).await;
                    delay_seconds = (delay_seconds * 2).min(60);
                }
            }
        }
    });
}

async fn read_github_file(
    github: &GitHubConfig,
    token: &str,
    repository: &str,
    path: &str,
) -> Result<RemoteFile, String> {
    let url = format!(
        "{}/repos/{}/contents/{}?ref={}",
        github.api_base, repository, path, GITHUB_BRANCH
    );
    let (status, body) = github.request(token, "GET", &url, None).await?;

    if status == 404 {
        return Ok(RemoteFile::default());
    }

    if !(200..300).contains(&status) {
        return Err(format!(
            "GitHub returned {} while reading {}: {}",
            status,
            path,
            short_body(&body)
        ));
    }

    let body: serde_json::Value = serde_json::from_str(&body)
        .map_err(|error| format!("Invalid GitHub response: {}", error))?;

    let encoded = body
        .get("content")
        .and_then(|value| value.as_str())
        .unwrap_or_default()
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect::<String>();

    let decoded = STANDARD
        .decode(encoded)
        .map_err(|error| format!("Invalid GitHub file content: {}", error))?;
    let content = String::from_utf8(decoded)
        .map_err(|error| format!("Invalid GitHub file text: {}", error))?;

    let sha = body
        .get("sha")
        .and_then(|value| value.as_str())
        .map(|value| value.to_string());

    Ok(RemoteFile {
        content: Some(content),
        sha,
    })
}

fn build_accounts_document(accounts: &[BackupAccount]) -> String {
    let mut markdown = "# Veyron Accounts\n\n| User ID | Username |\n| ---: | --- |\n".to_string();

    let mut newest_first = accounts.to_vec();
    newest_first.sort_by(|left, right| right.id.cmp(&left.id));

    for account in newest_first {
        markdown.push_str(&format!(
            "| {} | {} |\n",
            account.id,
            escape_markdown_username(&account.username)
        ));
    }

    markdown
}

fn escape_markdown_username(username: &str) -> String {
    let mut escaped = String::new();

    for character in username.chars() {
        match character {
            '\\' => escaped.push_str("\\\\"),
            '|' => escaped.push_str("\\|"),
            '\n' | '\r' => escaped.push(' '),
            other => escaped.push(other),
        }
    }

    escaped
}

fn short_body(body: &str) -> String {
    body.chars().take(300).collect()
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }

    let mut difference = 0u8;
    for (left_byte, right_byte) in left.iter().zip(right.iter()) {
        difference |= left_byte ^ right_byte;
    }
    difference == 0
}

fn error_response(
    status: StatusCode,
    message: &str,
) -> (StatusCode, Json<AccountResponse>) {
    response(status, false, message, None, None, None, None)
}

fn response(
    status: StatusCode,
    success: bool,
    message: &str,
    username: Option<String>,
    email: Option<String>,
    user_id: Option<i64>,
    session_token: Option<String>,
) -> (StatusCode, Json<AccountResponse>) {
    (
        status,
        Json(AccountResponse {
            success,
            message: message.to_string(),
            username,
            email,
            user_id,
            session_token,
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn username_rules_are_strict() {
        assert!(validate_username("Player_1").is_ok());
        assert!(validate_username("ab").is_err());
        assert!(validate_username("a".repeat(21).as_str()).is_err());
        assert!(validate_username("victim@example.com").is_err());
        assert!(validate_username("Bad Name").is_err());
        assert!(validate_username("Evil\nRow").is_err());
    }

    #[test]
    fn email_rules_reject_broken_addresses() {
        assert!(validate_email("user@example.com").is_ok());
        assert!(validate_email("first.last+tag@sub.example.co.uk").is_ok());
        assert!(validate_email("a@b..com").is_err());
        assert!(validate_email("@example.com").is_err());
        assert!(validate_email("user@example").is_err());
        assert!(validate_email("user@@example.com").is_err());
        assert!(validate_email(".user@example.com").is_err());
        assert!(validate_email("user@-example.com").is_err());
    }

    #[test]
    fn password_rules_are_enforced() {
        assert!(validate_password("12345678").is_ok());
        assert!(validate_password("1234567").is_err());
        assert!(validate_password(&"a".repeat(65)).is_err());
    }

    #[test]
    fn public_document_escapes_usernames_and_lists_newest_first() {
        let accounts = vec![
            BackupAccount {
                id: 1,
                username: "Old_User".to_string(),
                email: "old@example.com".to_string(),
                password_hash: "hash".to_string(),
                terms_version: CURRENT_TERMS_VERSION.to_string(),
                terms_accepted_at: 1,
                age_confirmed: true,
                age_confirmed_at: 1,
            },
            BackupAccount {
                id: 2,
                username: "New_User".to_string(),
                email: "new@example.com".to_string(),
                password_hash: "hash".to_string(),
                terms_version: CURRENT_TERMS_VERSION.to_string(),
                terms_accepted_at: 2,
                age_confirmed: true,
                age_confirmed_at: 2,
            },
        ];

        let document = build_accounts_document(&accounts);
        let new_position = document.find("| 2 | New_User |").expect("new user");
        let old_position = document.find("| 1 | Old_User |").expect("old user");
        assert!(new_position < old_position);
        assert!(!document.contains("example.com"));
    }

    #[test]
    fn old_backup_files_without_consent_fields_still_parse() {
        let old_backup = r#"{
            "users": [{
                "id": 2,
                "username": "Smgidk",
                "email": "owner@example.com",
                "password_hash": "hash",
                "terms_version": "2026-12-08",
                "terms_accepted_at": 100
            }]
        }"#;

        let document: BackupDocument = serde_json::from_str(old_backup).expect("old backup");
        assert_eq!(document.users.len(), 1);
        assert!(!document.users[0].age_confirmed);
        assert_eq!(document.users[0].age_confirmed_at, 0);
        assert_eq!(document.stats, BackupStats::default());
    }

    #[test]
    fn visitor_stats_count_visitors_and_visits_separately() {
        let connection = Connection::open_in_memory().expect("in-memory database");
        prepare_database(&connection).expect("prepare database");

        assert_eq!(
            read_site_stats(&connection).expect("initial stats"),
            BackupStats {
                visitors: 0,
                visits: 0,
            }
        );

        assert_eq!(
            record_visit(&connection, true).expect("first visit"),
            BackupStats {
                visitors: 1,
                visits: 1,
            }
        );
        assert_eq!(
            record_visit(&connection, false).expect("repeat visit"),
            BackupStats {
                visitors: 1,
                visits: 2,
            }
        );
        assert_eq!(
            record_visit(&connection, true).expect("second visitor"),
            BackupStats {
                visitors: 2,
                visits: 3,
            }
        );
    }

    #[test]
    fn visitor_dedupe_window_is_per_ip() {
        let mut dedupe = VisitDedupe::default();
        let now = Instant::now();
        let window = Duration::from_secs(3600);

        assert!(dedupe.count_as_new_visitor("203.0.113.10", now, window));
        assert!(!dedupe.count_as_new_visitor(
            "203.0.113.10",
            now + Duration::from_secs(60),
            window
        ));
        assert!(dedupe.count_as_new_visitor("203.0.113.11", now, window));
        assert!(dedupe.count_as_new_visitor(
            "203.0.113.10",
            now + window,
            window
        ));
    }

    #[test]
    fn stats_backup_merges_without_lowering_counts() {
        let connection = Connection::open_in_memory().expect("in-memory database");
        prepare_database(&connection).expect("prepare database");
        record_visit(&connection, true).expect("record visit");

        let raised = merge_remote_stats(
            &connection,
            &BackupStats {
                visitors: 10,
                visits: 25,
            },
        )
        .expect("merge higher stats");
        assert_eq!(
            raised,
            BackupStats {
                visitors: 10,
                visits: 25,
            }
        );

        let kept = merge_remote_stats(
            &connection,
            &BackupStats {
                visitors: 3,
                visits: 4,
            },
        )
        .expect("merge lower stats");
        assert_eq!(
            kept,
            BackupStats {
                visitors: 10,
                visits: 25,
            }
        );
        assert_eq!(read_site_stats(&connection).expect("stored stats"), kept);
    }

    #[test]
    fn backup_document_round_trips_visitor_stats() {
        let document = BackupDocument {
            users: Vec::new(),
            stats: BackupStats {
                visitors: 7,
                visits: 42,
            },
        };
        let json = serde_json::to_string(&document).expect("serialize backup");
        let parsed = parse_backup_content(Some(&json)).expect("parse backup");
        assert_eq!(parsed.stats, document.stats);
        assert_eq!(
            parse_backup_content(None).expect("empty backup").stats,
            BackupStats::default()
        );
    }

    #[test]
    fn user_search_matches_prefixes_first_and_never_exposes_email() {
        let connection = Connection::open_in_memory().expect("in-memory database");
        prepare_database(&connection).expect("prepare database");

        for (username, email) in [
            ("Frogo23", "frogo@example.com"),
            ("Frogo_Fan", "fan@example.com"),
            ("BigFrogo", "big@example.com"),
            ("Other", "frogo-secret@example.com"),
            ("Smgidk", "owner@example.com"),
        ] {
            connection
                .execute(
                    "INSERT INTO accounts (username, email, password_hash) VALUES (?1, ?2, 'hash')",
                    params![username, email],
                )
                .expect("insert account");
        }

        let results = search_accounts(&connection, "frogo", 8).expect("search");
        let usernames: Vec<&str> = results
            .iter()
            .map(|user| user.username.as_str())
            .collect();
        assert_eq!(usernames, vec!["Frogo23", "Frogo_Fan", "BigFrogo"]);
        assert_eq!(results[0].id, 1);
        assert!(!serde_json::to_string(&results)
            .expect("serialize search results")
            .contains("example.com"));
        assert!(search_accounts(&connection, "secret", 8)
            .expect("search should not match emails")
            .is_empty());
    }

    #[test]
    fn user_search_treats_wildcards_literally_and_limits_results() {
        let connection = Connection::open_in_memory().expect("in-memory database");
        prepare_database(&connection).expect("prepare database");

        for index in 0..10 {
            let username = format!("Player_{:02}", index);
            connection
                .execute(
                    "INSERT INTO accounts (username, email, password_hash) VALUES (?1, ?2, 'hash')",
                    params![username, format!("player{}@example.com", index)],
                )
                .expect("insert account");
        }

        let underscore = search_accounts(&connection, "_", 8).expect("underscore search");
        assert_eq!(underscore.len(), 8);
        assert!(underscore
            .iter()
            .all(|user| user.username.starts_with("Player_")));
        assert!(search_accounts(&connection, "%", 8)
            .expect("percent search")
            .is_empty());
        let substring = search_accounts(&connection, "er_0", 8).expect("substring search");
        assert!(!substring.is_empty());
        assert!(substring
            .iter()
            .all(|user| user.username.contains("er_0")));
        assert!(search_accounts(&connection, "frogo", 8)
            .expect("no match")
            .is_empty());
    }

    #[test]
    fn schema_migration_adds_consent_columns_and_enforces_case_insensitive_uniqueness() {
        let connection = Connection::open_in_memory().expect("in-memory database");
        prepare_database(&connection).expect("prepare database");

        for (username, email) in [("First_User", "first@example.com"), ("Second_User", "second@example.com")] {
            connection
                .execute(
                    "INSERT INTO accounts (username, email, password_hash) VALUES (?1, ?2, 'hash')",
                    params![username, email],
                )
                .expect("insert account");
        }

        assert!(connection
            .execute(
                "INSERT INTO accounts (username, email, password_hash) VALUES ('first_user', 'other@example.com', 'hash')",
                [],
            )
            .is_err());
        assert!(connection
            .execute(
                "INSERT INTO accounts (username, email, password_hash) VALUES ('Third_User', 'FIRST@example.com', 'hash')",
                [],
            )
            .is_err());

        let account = find_account(&Mutex::new(connection), "FIRST@EXAMPLE.COM")
            .expect("query")
            .expect("account found by case-insensitive email");
        assert_eq!(account.username, "First_User");
    }
}
