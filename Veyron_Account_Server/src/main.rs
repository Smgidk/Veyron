use axum::{
    extract::State,
    http::{header, Method, StatusCode},
    routing::{get, post},
    Json, Router,
};

use argon2::{
    password_hash::{
        PasswordHash,
        PasswordHasher,
        PasswordVerifier,
        SaltString,
    },
    Argon2,
};

use rand_core::OsRng;

use rusqlite::{params, Connection};

use serde::{Deserialize, Serialize};

use base64::{engine::general_purpose::STANDARD, Engine as _};

use std::{
    io::Write,
    net::SocketAddr,
    process::{Command, Stdio},
    sync::{Arc, Mutex},
};

use tokio::net::TcpListener;

use tower_http::cors::{Any, CorsLayer};

const SERVER_ADDRESS: &str = "127.0.0.1:3000";
const DATABASE_FILE: &str = "veyron_accounts.db";
const GITHUB_REPOSITORY: &str = "smgidk/Veyron";
const GITHUB_BRANCH: &str = "main";
const GITHUB_ACCOUNTS_PATH: &str = "ACCOUNTS.md";
const GITHUB_BACKUP_FILE: &str = "accounts.json";

#[derive(Clone)]
struct AppState {
    database: Arc<Mutex<Connection>>,
}

#[derive(Debug, Deserialize)]
struct AccountRequest {
    username: String,
    password: String,
    #[serde(default)]
    email: String,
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
}

#[derive(Debug, Serialize, Deserialize)]
struct BackupAccount {
    id: i64,
    username: String,
    email: String,
    password_hash: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct BackupDocument {
    users: Vec<BackupAccount>,
}

#[tokio::main]
async fn main() {
    println!("=================================");
    println!("      VEYRON ACCOUNT SERVER");
    println!("=================================");
    println!();

    let database_file = std::env::var("VEYRON_DATABASE_FILE")
        .unwrap_or_else(|_| DATABASE_FILE.to_string());

    println!("Opening account database: {}", database_file);

    let connection = match Connection::open(&database_file) {
        Ok(connection) => connection,
        Err(error) => {
            eprintln!("Failed to open database:");
            eprintln!("{}", error);
            return;
        }
    };

    if let Err(error) = connection.execute(
        "
        CREATE TABLE IF NOT EXISTS accounts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            email TEXT NOT NULL DEFAULT '',
            password_hash TEXT NOT NULL
        )
        ",
        [],
    ) {
        eprintln!("Failed to create accounts table:");
        eprintln!("{}", error);
        return;
    }

    if let Err(error) = add_column_if_missing(&connection, "email", "TEXT NOT NULL DEFAULT ''") {
        eprintln!("Failed to update accounts table:");
        eprintln!("{}", error);
        return;
    }

    if let Err(error) = connection.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_accounts_email ON accounts(email) WHERE email <> ''",
        [],
    ) {
        eprintln!("Failed to protect email addresses:");
        eprintln!("{}", error);
        return;
    }

    if let Err(error) = restore_accounts_backup(&connection) {
        eprintln!("Failed to restore account backup:");
        eprintln!("{}", error);
        return;
    }

    println!("Database ready.");
    println!();

    let state = AppState {
        database: Arc::new(Mutex::new(connection)),
    };

    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
        .allow_headers([header::CONTENT_TYPE, header::AUTHORIZATION, header::ACCEPT]);

    let app = Router::new()
        .route("/health", get(health))
        .route("/register", post(register))
        .route("/login", post(login))
        .layer(cors)
        .with_state(state);

    let server_address = match std::env::var("PORT") {
        Ok(port) if !port.trim().is_empty() => format!("0.0.0.0:{}", port.trim()),
        _ => SERVER_ADDRESS.to_string(),
    };

    let address: SocketAddr = match server_address.parse() {
        Ok(address) => address,
        Err(error) => {
            eprintln!("Invalid server address:");
            eprintln!("{}", error);
            return;
        }
    };

    println!("=================================");
    println!("      ACCOUNT SERVER ONLINE");
    println!("=================================");
    println!();
    println!("Server: http://{}", server_address);
    println!();
    println!("Endpoints:");
    println!("  POST /register");
    println!("  POST /login");
    println!();
    println!("GitHub user document:");
    println!("  {}/{} on {}", GITHUB_REPOSITORY, GITHUB_ACCOUNTS_PATH, GITHUB_BRANCH);
    if std::env::var("VEYRON_GITHUB_TOKEN").is_ok() {
        println!("  Auto-update token: loaded");
    } else {
        println!("  Auto-update token: MISSING - set VEYRON_GITHUB_TOKEN to enable it");
    }
    println!();
    println!("Waiting for Veyron clients...");
    println!();

    let listener = match TcpListener::bind(address).await {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("Could not start account server:");
            eprintln!("{}", error);
            return;
        }
    };

    if let Err(error) = axum::serve(listener, app).await {
        eprintln!("Server stopped:");
        eprintln!("{}", error);
    }
}

async fn health() -> &'static str {
    "ok"
}

async fn register(
    State(state): State<AppState>,
    Json(request): Json<AccountRequest>,
) -> (StatusCode, Json<AccountResponse>) {
    let username = request.username.trim().to_string();
    let email = request.email.trim().to_lowercase();
    let password = request.password;

    if username.is_empty() {
        return response(
            StatusCode::BAD_REQUEST,
            false,
            "Username cannot be empty.",
            None,
            None,
            None,
        );
    }

    if email.is_empty() {
        return response(
            StatusCode::BAD_REQUEST,
            false,
            "Email cannot be empty.",
            None,
            None,
            None,
        );
    }

    if !valid_email(&email) {
        return response(
            StatusCode::BAD_REQUEST,
            false,
            "Enter a valid email address.",
            None,
            None,
            None,
        );
    }

    if password.is_empty() {
        return response(
            StatusCode::BAD_REQUEST,
            false,
            "Password cannot be empty.",
            None,
            None,
            None,
        );
    }

    if username.len() < 3 {
        return response(
            StatusCode::BAD_REQUEST,
            false,
            "Username must be at least 3 characters.",
            None,
            None,
            None,
        );
    }

    if username.len() > 24 {
        return response(
            StatusCode::BAD_REQUEST,
            false,
            "Username must be 24 characters or less.",
            None,
            None,
            None,
        );
    }

    if password.len() < 4 {
        return response(
            StatusCode::BAD_REQUEST,
            false,
            "Password must be at least 4 characters.",
            None,
            None,
            None,
        );
    }

    let password_hash = match hash_password(&password) {
        Ok(hash) => hash,
        Err(error) => {
            eprintln!("Password hashing error: {}", error);

            return response(
                StatusCode::INTERNAL_SERVER_ERROR,
                false,
                "Could not create account.",
                None,
                None,
                None,
            );
        }
    };

    let user_id = {
        let database = match state.database.lock() {
            Ok(database) => database,
            Err(_) => {
                return response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    false,
                    "Database error.",
                    None,
                    None,
                    None,
                );
            }
        };

        let result = database.execute(
            "INSERT INTO accounts (username, email, password_hash) VALUES (?1, ?2, ?3)",
            params![username, email, password_hash],
        );

        match result {
            Ok(_) => database.last_insert_rowid(),
            Err(error) => {
                let error_text = error.to_string();

                if error_text.contains("UNIQUE") {
                    return response(
                        StatusCode::CONFLICT,
                        false,
                        "Username or email is already taken.",
                        None,
                        None,
                        None,
                    );
                }

                eprintln!("Database error: {}", error);

                return response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    false,
                    "Could not create account.",
                    None,
                    None,
                    None,
                );
            }
        }
    };

    println!("New account registered: {} (#{})", username, user_id);
    update_github_user_document(user_id, &username);
    update_accounts_backup(&state.database);

    response(
        StatusCode::OK,
        true,
        "Account created successfully.",
        Some(username),
        Some(email),
        Some(user_id),
    )
}

async fn login(
    State(state): State<AppState>,
    Json(request): Json<AccountRequest>,
) -> (StatusCode, Json<AccountResponse>) {
    let username = request.username.trim().to_string();
    let password = request.password;

    if username.is_empty() || password.is_empty() {
        return response(
            StatusCode::BAD_REQUEST,
            false,
            "Username and password are required.",
            None,
            None,
            None,
        );
    }

    let account: Result<(i64, String, String, String), _> = {
        let database = match state.database.lock() {
            Ok(database) => database,
            Err(_) => {
                return response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    false,
                    "Database error.",
                    None,
                    None,
                    None,
                );
            }
        };

        database.query_row(
            "SELECT id, username, email, password_hash FROM accounts WHERE username = ?1 OR (email <> '' AND email = ?1)",
            params![username],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
    };

    let (user_id, username, email, password_hash) = match account {
        Ok(data) => data,
        Err(rusqlite::Error::QueryReturnedNoRows) => {
            return response(
                StatusCode::UNAUTHORIZED,
                false,
                "Invalid username or password.",
                None,
                None,
                None,
            );
        }
        Err(error) => {
            eprintln!("Database error: {}", error);

            return response(
                StatusCode::INTERNAL_SERVER_ERROR,
                false,
                "Database error.",
                None,
                None,
                None,
            );
        }
    };

    match verify_password(&password, &password_hash) {
        Ok(true) => {
            println!("Successful login: {} (#{})", username, user_id);

            response(
                StatusCode::OK,
                true,
                "Login successful.",
                Some(username),
                Some(email),
                Some(user_id),
            )
        }
        Ok(false) => response(
            StatusCode::UNAUTHORIZED,
            false,
            "Invalid username or password.",
            None,
            None,
            None,
        ),
        Err(error) => {
            eprintln!("Password verification error: {}", error);

            response(
                StatusCode::INTERNAL_SERVER_ERROR,
                false,
                "Could not verify password.",
                None,
                None,
                None,
            )
        }
    }
}

fn add_column_if_missing(connection: &Connection, column: &str, definition: &str) -> Result<(), rusqlite::Error> {
    let exists = {
        let mut statement = connection.prepare("PRAGMA table_info(accounts)")?;
        let rows = statement.query_map([], |row| {
            let name: String = row.get(1)?;
            Ok(name)
        })?;

        let exists = rows
            .filter_map(|row| row.ok())
            .any(|name| name == column);
        exists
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

fn valid_email(email: &str) -> bool {
    let mut parts = email.split('@');
    let local = parts.next().unwrap_or_default();
    let domain = parts.next().unwrap_or_default();

    !local.is_empty()
        && !domain.is_empty()
        && parts.next().is_none()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
}

fn hash_password(password: &str) -> Result<String, String> {
    let salt = SaltString::generate(&mut OsRng);

    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|error| error.to_string())
}

fn verify_password(password: &str, password_hash: &str) -> Result<bool, String> {
    let parsed_hash = PasswordHash::new(password_hash)
        .map_err(|error| error.to_string())?;

    match Argon2::default().verify_password(password.as_bytes(), &parsed_hash) {
        Ok(()) => Ok(true),
        Err(argon2::password_hash::Error::Password) => Ok(false),
        Err(error) => Err(error.to_string()),
    }
}

fn update_github_user_document(user_id: i64, username: &str) {
    let token = match std::env::var("VEYRON_GITHUB_TOKEN") {
        Ok(token) if !token.trim().is_empty() => token.trim().to_string(),
        _ => {
            println!("GitHub document not updated: VEYRON_GITHUB_TOKEN is not set.");
            return;
        }
    };

    let (mut markdown, sha) = match read_github_document(&token) {
        Ok(data) => data,
        Err(error) => {
            eprintln!("Could not read {}: {}", GITHUB_ACCOUNTS_PATH, error);
            return;
        }
    };

    markdown = add_user_to_document(markdown, user_id, username);

    if let Err(error) = write_github_document(&token, &markdown, &sha, user_id, username) {
        eprintln!("Could not update {}: {}", GITHUB_ACCOUNTS_PATH, error);
    } else {
        println!("Updated {}/{} for {} (#{}).", GITHUB_REPOSITORY, GITHUB_ACCOUNTS_PATH, username, user_id);
    }
}

fn backup_configuration() -> Option<(String, String)> {
    let token = std::env::var("VEYRON_GITHUB_TOKEN").ok()?.trim().to_string();
    let repository = std::env::var("VEYRON_ACCOUNTS_BACKUP_REPO").ok()?.trim().to_string();

    if token.is_empty() || repository.is_empty() {
        return None;
    }

    Some((token, repository))
}

fn restore_accounts_backup(connection: &Connection) -> Result<(), String> {
    let Some((token, repository)) = backup_configuration() else {
        println!("Account backup: disabled (set VEYRON_ACCOUNTS_BACKUP_REPO to enable).");
        return Ok(());
    };

    println!("Restoring account backup from {}/{}", repository, GITHUB_BACKUP_FILE);

    let (content, _) = read_github_backup(&token, &repository)?;

    match content {
        Some(content) => {
            let document: BackupDocument = serde_json::from_str(&content)
                .map_err(|error| format!("Could not read account backup: {}", error))?;

            let existing: i64 = connection
                .query_row("SELECT COUNT(*) FROM accounts", [], |row| row.get(0))
                .map_err(|error| error.to_string())?;

            if existing == 0 {
                for account in document.users {
                    connection
                        .execute(
                            "INSERT INTO accounts (id, username, email, password_hash) VALUES (?1, ?2, ?3, ?4)",
                            params![account.id, account.username, account.email, account.password_hash],
                        )
                        .map_err(|error| {
                            format!("Could not restore account #{}: {}", account.id, error)
                        })?;
                }

                println!("Account backup restored.");
            } else {
                println!("Local accounts found; keeping them.");
            }
        }
        None => {
            println!("Account backup is missing; creating it.");
            save_accounts_backup(connection)?;
        }
    }

    Ok(())
}

fn read_github_backup(
    token: &str,
    repository: &str,
) -> Result<(Option<String>, Option<String>), String> {
    let url = format!(
        "https://api.github.com/repos/{}/contents/{}?ref={}",
        repository, GITHUB_BACKUP_FILE, GITHUB_BRANCH
    );
    let (status, body) = curl_github(token, "GET", &url, None)?;

    if status == 404 {
        return Ok((None, None));
    }

    if !(200..300).contains(&status) {
        return Err(format!("GitHub returned {}: {}", status, body));
    }

    let body: serde_json::Value = serde_json::from_str(&body)
        .map_err(|error| error.to_string())?;

    let encoded = body
        .get("content")
        .and_then(|value| value.as_str())
        .unwrap_or_default()
        .replace('\n', "");

    let decoded = STANDARD
        .decode(encoded)
        .map_err(|error| error.to_string())?;
    let content = String::from_utf8(decoded).map_err(|error| error.to_string())?;
    let sha = body
        .get("sha")
        .and_then(|value| value.as_str())
        .map(|value| value.to_string());

    Ok((Some(content), sha))
}

fn collect_accounts(connection: &Connection) -> Result<Vec<BackupAccount>, String> {
    let mut statement = connection
        .prepare("SELECT id, username, email, password_hash FROM accounts ORDER BY id")
        .map_err(|error| error.to_string())?;

    let rows = statement
        .query_map([], |row| {
            Ok(BackupAccount {
                id: row.get(0)?,
                username: row.get(1)?,
                email: row.get(2)?,
                password_hash: row.get(3)?,
            })
        })
        .map_err(|error| error.to_string())?;

    let mut accounts = Vec::new();

    for row in rows {
        accounts.push(row.map_err(|error| error.to_string())?);
    }

    Ok(accounts)
}

fn save_accounts_backup(connection: &Connection) -> Result<(), String> {
    let users = collect_accounts(connection)?;
    upload_accounts(users)
}

fn update_accounts_backup(database: &Mutex<Connection>) {
    let users = match database.lock() {
        Ok(database) => match collect_accounts(&database) {
            Ok(users) => users,
            Err(error) => {
                eprintln!("Could not read accounts for backup: {}", error);
                return;
            }
        },
        Err(_) => {
            eprintln!("Could not read accounts for backup: database lock failed.");
            return;
        }
    };

    if let Err(error) = upload_accounts(users) {
        eprintln!("Could not update account backup: {}", error);
    }
}

fn upload_accounts(users: Vec<BackupAccount>) -> Result<(), String> {
    let Some((token, repository)) = backup_configuration() else {
        return Ok(());
    };

    let (_, sha) = read_github_backup(&token, &repository)?;
    let document = BackupDocument { users };
    let content = serde_json::to_string_pretty(&document)
        .map_err(|error| error.to_string())?;
    let url = format!(
        "https://api.github.com/repos/{}/contents/{}",
        repository, GITHUB_BACKUP_FILE
    );
    let mut payload = serde_json::json!({
        "message": "Update Veyron account backup",
        "content": STANDARD.encode(content),
        "branch": GITHUB_BRANCH,
    });

    if let Some(sha) = sha {
        payload["sha"] = serde_json::json!(sha);
    }

    let body = serde_json::to_string(&payload).map_err(|error| error.to_string())?;
    let (status, response) = curl_github(&token, "PUT", &url, Some(&body))?;

    if !(200..300).contains(&status) {
        return Err(format!("GitHub returned {}: {}", status, response));
    }

    Ok(())
}

fn read_github_document(token: &str) -> Result<(String, Option<String>), String> {
    let url = format!(
        "https://api.github.com/repos/{}/contents/{}?ref={}",
        GITHUB_REPOSITORY, GITHUB_ACCOUNTS_PATH, GITHUB_BRANCH
    );
    let (status, body) = curl_github(token, "GET", &url, None)?;

    if status == 404 {
        return Ok((default_accounts_document(), None));
    }

    if !(200..300).contains(&status) {
        return Err(format!("GitHub returned {}: {}", status, body));
    }

    let body: serde_json::Value = serde_json::from_str(&body)
        .map_err(|error| error.to_string())?;

    let encoded = body
        .get("content")
        .and_then(|value| value.as_str())
        .unwrap_or_default()
        .replace('\n', "");

    let decoded = STANDARD
        .decode(encoded)
        .map_err(|error| error.to_string())?;
    let markdown = String::from_utf8(decoded).map_err(|error| error.to_string())?;
    let sha = body
        .get("sha")
        .and_then(|value| value.as_str())
        .map(|value| value.to_string());

    Ok((markdown, sha))
}

fn write_github_document(
    token: &str,
    markdown: &str,
    sha: &Option<String>,
    user_id: i64,
    username: &str,
) -> Result<(), String> {
    let url = format!(
        "https://api.github.com/repos/{}/contents/{}",
        GITHUB_REPOSITORY, GITHUB_ACCOUNTS_PATH
    );

    let mut payload = serde_json::json!({
        "message": format!("Add Veyron user {} (#{})", username, user_id),
        "content": STANDARD.encode(markdown),
        "branch": GITHUB_BRANCH,
    });

    if let Some(sha) = sha {
        payload["sha"] = serde_json::json!(sha);
    }

    let request_body = serde_json::to_string(&payload)
        .map_err(|error| error.to_string())?;
    let (status, body) = curl_github(token, "PUT", &url, Some(&request_body))?;

    if !(200..300).contains(&status) {
        return Err(format!("GitHub returned {}: {}", status, body));
    }

    Ok(())
}

fn curl_github(
    token: &str,
    method: &str,
    url: &str,
    body: Option<&str>,
) -> Result<(u16, String), String> {
    let mut command = Command::new("curl");
    command.args([
        "--silent",
        "--show-error",
        "--location",
        "--retry",
        "2",
        "--retry-delay",
        "1",
        "--request",
        method,
        "--header",
        &format!("Authorization: Bearer {}", token),
        "--header",
        "Accept: application/vnd.github+json",
        "--header",
        "User-Agent: veyron-account-server",
        "--header",
        "X-GitHub-Api-Version: 2022-11-28",
        "--write-out",
        "\n%{http_code}",
    ]);

    if body.is_some() {
        command.args([
            "--header",
            "Content-Type: application/json",
            "--data-binary",
            "@-",
        ]);
    }

    command.arg(url);

    if let Some(body) = body {
        command.stdin(Stdio::piped());
        let mut child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| format!("Could not run curl: {}", error))?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(body.as_bytes())
                .map_err(|error| error.to_string())?;
        }

        let output = child.wait_with_output().map_err(|error| error.to_string())?;
        parse_curl_output(output)
    } else {
        let output = command.output().map_err(|error| format!("Could not run curl: {}", error))?;
        parse_curl_output(output)
    }
}

fn parse_curl_output(output: std::process::Output) -> Result<(u16, String), String> {
    if !output.status.success() {
        let error = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(if error.is_empty() {
            "curl failed.".to_string()
        } else {
            error
        });
    }

    let text = String::from_utf8_lossy(&output.stdout).to_string();
    let (body, status) = text.rsplit_once('\n').ok_or("Invalid GitHub response.")?;
    let status = status
        .trim()
        .parse::<u16>()
        .map_err(|_| "Invalid GitHub status code.")?;

    Ok((status, body.to_string()))
}

fn default_accounts_document() -> String {
    "# Veyron Accounts\n\n| User ID | Username |\n| ---: | --- |\n".to_string()
}

fn add_user_to_document(mut markdown: String, user_id: i64, username: &str) -> String {
    let line = format!("| {} | {} |\n", user_id, username.replace('|', "\\|"));
    let marker = "| ---: | --- |\n";

    if let Some(index) = markdown.find(marker) {
        let insert_at = index + marker.len();
        if markdown[insert_at..].contains(&line) {
            return markdown;
        }
        markdown.insert_str(insert_at, &line);
        return markdown;
    }

    if !markdown.ends_with('\n') {
        markdown.push('\n');
    }
    markdown.push_str(&line);
    markdown
}

fn response(
    status: StatusCode,
    success: bool,
    message: &str,
    username: Option<String>,
    email: Option<String>,
    user_id: Option<i64>,
) -> (StatusCode, Json<AccountResponse>) {
    (
        status,
        Json(AccountResponse {
            success,
            message: message.to_string(),
            username,
            email,
            user_id,
        }),
    )
}
