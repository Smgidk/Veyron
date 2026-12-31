mod session;

use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        State,
    },
    http::{header, HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    env,
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex, MutexGuard,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::{Notify, OwnedSemaphorePermit, Semaphore},
    time::{interval, timeout, MissedTickBehavior},
};

const TCP_SERVER_ADDRESS: &str = "0.0.0.0:4000";
const DEFAULT_HTTP_PORT: u16 = 10000;

// Snapshots are sent on a fixed tick instead of once per received position.
const SNAPSHOT_INTERVAL: Duration = Duration::from_millis(50);
const MAX_CONNECTIONS: usize = 256;
const MAX_QUEUED_MESSAGES: usize = 64;
const MAX_MESSAGES_PER_BATCH: usize = 16;
const MAX_INCOMING_BYTES: usize = 4096;
const MAX_CHAT_CHARS: usize = 200;
// Idle connections that never authenticate must not occupy the connection cap.
const JOIN_TIMEOUT: Duration = Duration::from_secs(10);
// A client that stops reading is disconnected instead of stalling forever.
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

const TOTAL_RATE_LIMIT: usize = 80;
const TOTAL_RATE_WINDOW: Duration = Duration::from_secs(1);
const STATE_RATE_LIMIT: usize = 40;
const STATE_RATE_WINDOW: Duration = Duration::from_secs(1);
const CHAT_RATE_LIMIT: usize = 5;
const CHAT_RATE_WINDOW: Duration = Duration::from_secs(5);

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum GameMode {
    #[default]
    Lobby,
    MeetingRoom,
    Dropper,
    NewMap,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
enum ClientMessage {
    Join {
        #[serde(default)]
        session_token: String,
    },
    State {
        x: f32,
        y: f32,
        z: f32,
        rotation_y: f32,
        grounded: bool,
        #[serde(default)]
        game_mode: GameMode,
    },
    Chat {
        message: String,
    },
}

#[derive(Serialize, Deserialize, Clone, Debug)]
enum ServerMessage {
    Welcome {
        id: u64,
    },
    Snapshot {
        players: Vec<NetPlayer>,
    },
    Chat {
        username: String,
        message: String,
    },
    ServerInfo {
        message: String,
    },
    Error {
        message: String,
        reconnect: bool,
    },
}

#[derive(Serialize, Deserialize, Clone, Debug)]
struct NetPlayer {
    id: u64,
    username: String,
    x: f32,
    y: f32,
    z: f32,
    rotation_y: f32,
    grounded: bool,
    #[serde(default)]
    game_mode: GameMode,
}

struct ClientState {
    account_id: i64,
    player: NetPlayer,
    outbox: Outbox,
}

type Clients = Arc<Mutex<HashMap<u64, ClientState>>>;

#[derive(Clone)]
struct ServerState {
    clients: Clients,
    next_id: Arc<AtomicU64>,
    dirty: Arc<AtomicBool>,
    muted: Arc<Mutex<HashSet<i64>>>,
    connection_slots: Arc<Semaphore>,
    session_secret: Arc<Vec<u8>>,
    admin_token: Option<Arc<String>>,
}

impl ServerState {
    fn new(session_secret: Vec<u8>, admin_token: Option<Arc<String>>) -> Self {
        Self {
            clients: Arc::new(Mutex::new(HashMap::new())),
            next_id: Arc::new(AtomicU64::new(1)),
            dirty: Arc::new(AtomicBool::new(false)),
            muted: Arc::new(Mutex::new(HashSet::new())),
            connection_slots: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            session_secret: Arc::new(session_secret),
            admin_token,
        }
    }

    fn allocate_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }
}

#[derive(Clone)]
struct Outbox {
    inner: Arc<OutboxInner>,
}

struct OutboxInner {
    state: Mutex<OutboxState>,
    notify: Notify,
}

struct OutboxState {
    snapshot: Option<Vec<NetPlayer>>,
    messages: VecDeque<ServerMessage>,
    closing: bool,
}

struct OutboxBatch {
    messages: Vec<ServerMessage>,
    close_after: bool,
}

impl Outbox {
    fn new() -> Self {
        Self {
            inner: Arc::new(OutboxInner {
                state: Mutex::new(OutboxState {
                    snapshot: None,
                    messages: VecDeque::new(),
                    closing: false,
                }),
                notify: Notify::new(),
            }),
        }
    }

    fn lock_state(&self) -> MutexGuard<'_, OutboxState> {
        match self.inner.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn send(&self, message: ServerMessage) -> bool {
        let mut state = self.lock_state();
        if state.closing {
            return false;
        }

        if state.messages.len() >= MAX_QUEUED_MESSAGES {
            // A client that stops reading must not make the server buffer forever.
            state.closing = true;
            state.messages.clear();
            state.snapshot = None;
            drop(state);
            self.inner.notify.notify_one();
            return false;
        }

        state.messages.push_back(message);
        drop(state);
        self.inner.notify.notify_one();
        true
    }

    fn send_snapshot(&self, players: Vec<NetPlayer>) -> bool {
        let mut state = self.lock_state();
        if state.closing {
            return false;
        }

        // Only the newest snapshot matters; slower clients skip intermediate ones.
        state.snapshot = Some(players);
        drop(state);
        self.inner.notify.notify_one();
        true
    }

    fn request_close(&self, flush_queued: bool) {
        let mut state = self.lock_state();
        state.closing = true;
        if !flush_queued {
            state.messages.clear();
            state.snapshot = None;
        }
        drop(state);
        self.inner.notify.notify_one();
    }

    fn is_closing(&self) -> bool {
        self.lock_state().closing
    }

    async fn next_batch(&self) -> Option<OutboxBatch> {
        loop {
            {
                let mut state = self.lock_state();
                if state.messages.is_empty() && state.snapshot.is_none() {
                    if state.closing {
                        return None;
                    }
                } else {
                    let mut messages = Vec::new();
                    while messages.len() < MAX_MESSAGES_PER_BATCH {
                        match state.messages.pop_front() {
                            Some(message) => messages.push(message),
                            None => break,
                        }
                    }
                    if let Some(players) = state.snapshot.take() {
                        messages.push(ServerMessage::Snapshot { players });
                    }
                    let close_after =
                        state.closing && state.messages.is_empty() && state.snapshot.is_none();
                    return Some(OutboxBatch {
                        messages,
                        close_after,
                    });
                }
            }

            // notify_one stores a permit, so a notification sent after the check
            // above still wakes this future.
            self.inner.notify.notified().await;
        }
    }
}

#[derive(Clone)]
struct JoinedSession {
    account_id: i64,
    username: String,
}

struct RateWindow {
    started: Instant,
    count: usize,
}

impl RateWindow {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            count: 0,
        }
    }

    fn allow(&mut self, limit: usize, window: Duration) -> bool {
        let now = Instant::now();
        if now.duration_since(self.started) >= window {
            self.started = now;
            self.count = 0;
        }

        if self.count >= limit {
            return false;
        }

        self.count += 1;
        true
    }
}

struct ConnectionLimits {
    total: RateWindow,
    state: RateWindow,
    chat: RateWindow,
}

impl ConnectionLimits {
    fn new() -> Self {
        Self {
            total: RateWindow::new(),
            state: RateWindow::new(),
            chat: RateWindow::new(),
        }
    }
}

#[derive(Deserialize)]
struct ModerateRequest {
    action: String,
    user_id: i64,
}

#[derive(Serialize)]
struct ModerateResponse {
    success: bool,
    message: String,
}

fn load_session_secret() -> Result<Vec<u8>, String> {
    match env::var("VEYRON_SESSION_SECRET") {
        Ok(value) => {
            let trimmed = value.trim();
            if trimmed.len() < 32 {
                return Err(
                    "VEYRON_SESSION_SECRET must be at least 32 characters.".to_string(),
                );
            }
            Ok(trimmed.as_bytes().to_vec())
        }
        Err(_) => {
            let production_like = env::var("PORT")
                .map(|port| !port.trim().is_empty())
                .unwrap_or(false);
            if production_like {
                Err(
                    "VEYRON_SESSION_SECRET must be set when PORT is set (at least 32 characters)."
                        .to_string(),
                )
            } else {
                eprintln!(
                    "WARNING: VEYRON_SESSION_SECRET is not set; using the local development secret."
                );
                Ok(session::DEV_SESSION_SECRET.as_bytes().to_vec())
            }
        }
    }
}

#[tokio::main]
async fn main() {
    println!("=================================");
    println!("       VEYRON MULTIPLAYER");
    println!("=================================");

    let session_secret = match load_session_secret() {
        Ok(secret) => secret,
        Err(error) => {
            eprintln!("{}", error);
            std::process::exit(1);
        }
    };

    let admin_token = env::var("VEYRON_ADMIN_TOKEN")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .map(Arc::new);

    let state = ServerState::new(session_secret, admin_token);

    // Re-send the latest player positions on a fixed tick.
    let snapshot_state = state.clone();
    tokio::spawn(async move {
        let mut ticker = interval(SNAPSHOT_INTERVAL);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            broadcast_snapshot_if_dirty(&snapshot_state);
        }
    });

    // Keep the existing TCP endpoint for the current Windows client.
    // Render exposes the HTTP/WebSocket port publicly; the extra TCP port
    // is useful for local testing and does not need to be publicly exposed.
    let tcp_state = state.clone();
    tokio::spawn(async move {
        if let Err(error) = run_tcp_server(tcp_state).await {
            eprintln!("TCP server stopped: {error}");
        }
    });

    let port = env::var("PORT")
        .ok()
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(DEFAULT_HTTP_PORT);
    let address = SocketAddr::from(([0, 0, 0, 0], port));
    let listener = match TcpListener::bind(address).await {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("Could not bind WebSocket/HTTP server on {address}: {error}");
            std::process::exit(1);
        }
    };

    let app = Router::new()
        .route("/", get(root))
        .route("/healthz", get(health))
        .route("/ws", get(websocket_route))
        .route("/admin/moderate", post(moderate))
        .with_state(state);

    println!("WebSocket server listening on {address}");
    println!("WebSocket route: /ws");
    println!("Health route: /healthz");
    if env::var("VEYRON_ADMIN_TOKEN")
        .map(|value| !value.trim().is_empty())
        .unwrap_or(false)
    {
        println!("Moderation route: /admin/moderate");
    }
    if let Err(error) = axum::serve(listener, app).await {
        eprintln!("WebSocket/HTTP server stopped: {error}");
        std::process::exit(1);
    }
}

async fn root() -> &'static str {
    "Veyron multiplayer server is online. Connect using the /ws WebSocket route."
}

async fn health() -> &'static str {
    "ok"
}

async fn websocket_route(
    ws: WebSocketUpgrade,
    State(state): State<ServerState>,
) -> impl IntoResponse {
    // Reject oversized frames/messages before they are buffered in memory.
    let ws = ws
        .max_message_size(MAX_INCOMING_BYTES)
        .max_frame_size(MAX_INCOMING_BYTES);
    let permit = match state.connection_slots.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "Veyron multiplayer is full right now. Please try again soon.",
            )
                .into_response();
        }
    };

    ws.on_upgrade(move |socket| handle_websocket(socket, state, permit))
        .into_response()
}

async fn handle_websocket(
    socket: WebSocket,
    state: ServerState,
    _connection_permit: OwnedSemaphorePermit,
) {
    let (mut socket_sender, mut socket_receiver) = socket.split();
    let outbox = Outbox::new();
    let writer_outbox = outbox.clone();

    let mut writer_task = tokio::spawn(async move {
        while let Some(batch) = writer_outbox.next_batch().await {
            for message in batch.messages {
                let json = match serde_json::to_string(&message) {
                    Ok(json) => json,
                    Err(error) => {
                        eprintln!("Could not serialize WebSocket message: {error}");
                        continue;
                    }
                };
                let sent = timeout(
                    WRITE_TIMEOUT,
                    socket_sender.send(Message::Text(json.into())),
                )
                .await;
                if !matches!(sent, Ok(Ok(()))) {
                    writer_outbox.request_close(false);
                    return;
                }
            }

            if batch.close_after {
                let _ = timeout(WRITE_TIMEOUT, socket_sender.send(Message::Close(None))).await;
                let _ = timeout(WRITE_TIMEOUT, socket_sender.close()).await;
                return;
            }
        }

        let _ = timeout(WRITE_TIMEOUT, socket_sender.send(Message::Close(None))).await;
        let _ = timeout(WRITE_TIMEOUT, socket_sender.close()).await;
    });

    let id = state.allocate_id();
    let mut joined: Option<JoinedSession> = None;
    let mut limits = ConnectionLimits::new();
    let join_started = Instant::now();

    loop {
        tokio::select! {
            incoming = socket_receiver.next() => {
                let message = match incoming {
                    Some(Ok(Message::Text(text))) => {
                        if text.len() > MAX_INCOMING_BYTES {
                            limits.total.allow(TOTAL_RATE_LIMIT, TOTAL_RATE_WINDOW);
                            outbox.send(ServerMessage::Error {
                                message: "Message too large.".to_string(),
                                reconnect: true,
                            });
                            continue;
                        }
                        match serde_json::from_str::<ClientMessage>(text.as_str()) {
                            Ok(message) => message,
                            Err(_) => {
                                // Ignore malformed packets, but they still count toward the rate limit.
                                limits.total.allow(TOTAL_RATE_LIMIT, TOTAL_RATE_WINDOW);
                                continue;
                            }
                        }
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    // Browser clients do not need to send binary data. Ping frames
                    // are handled by the WebSocket stack; ignore other frame types.
                    Some(Ok(_)) => continue,
                };

                if !limits.total.allow(TOTAL_RATE_LIMIT, TOTAL_RATE_WINDOW) {
                    continue;
                }

                process_client_message(
                    &state,
                    id,
                    &outbox,
                    &mut joined,
                    &mut limits,
                    message,
                );

                if outbox.is_closing() {
                    break;
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(100)) => {
                if outbox.is_closing()
                    || (joined.is_none() && join_started.elapsed() >= JOIN_TIMEOUT)
                {
                    break;
                }
            }
        }
    }

    remove_client(&state, id, joined.as_ref());
    outbox.request_close(true);
    if timeout(Duration::from_secs(2), &mut writer_task).await.is_err() {
        writer_task.abort();
    }
}

async fn run_tcp_server(state: ServerState) -> std::io::Result<()> {
    let listener = TcpListener::bind(TCP_SERVER_ADDRESS).await?;
    println!("TCP server listening on {TCP_SERVER_ADDRESS}");

    loop {
        let (stream, address) = listener.accept().await?;
        let permit = match state.connection_slots.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                drop(stream);
                continue;
            }
        };
        let connection_state = state.clone();
        tokio::spawn(async move {
            if let Err(error) =
                handle_tcp_client(stream, connection_state, address, permit).await
            {
                eprintln!("TCP client {address} error: {error}");
            }
        });
    }
}

// Read one newline-terminated line without letting a client grow memory
// without bound. Returns Ok(None) at EOF, Ok(Some(true)) for a complete line
// of at most MAX_INCOMING_BYTES bytes, and Ok(Some(false)) for an oversized
// line that was discarded up to its newline. Cancellation-safe: bytes already
// consumed are kept in `line`/`discarding`.
async fn read_capped_line<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    line: &mut Vec<u8>,
    discarding: &mut bool,
) -> std::io::Result<Option<bool>> {
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if *discarding {
                *discarding = false;
                line.clear();
                return Ok(Some(false));
            }
            if line.is_empty() {
                return Ok(None);
            }
            return Ok(Some(true));
        }

        let newline = available.iter().position(|byte| *byte == b'\n');
        let take = newline.map(|position| position + 1).unwrap_or(available.len());

        if *discarding {
            reader.consume(take);
            if newline.is_some() {
                *discarding = false;
                line.clear();
                return Ok(Some(false));
            }
            continue;
        }

        if line.len() + take > MAX_INCOMING_BYTES {
            reader.consume(take);
            line.clear();
            if newline.is_some() {
                return Ok(Some(false));
            }
            *discarding = true;
            continue;
        }

        line.extend_from_slice(&available[..take]);
        reader.consume(take);
        if newline.is_some() {
            return Ok(Some(true));
        }
    }
}

async fn handle_tcp_client(
    stream: TcpStream,
    state: ServerState,
    _address: SocketAddr,
    _connection_permit: OwnedSemaphorePermit,
) -> std::io::Result<()> {
    let id = state.allocate_id();
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let outbox = Outbox::new();
    let writer_outbox = outbox.clone();

    let mut writer_task = tokio::spawn(async move {
        while let Some(batch) = writer_outbox.next_batch().await {
            for message in batch.messages {
                let json = match serde_json::to_string(&message) {
                    Ok(json) => json,
                    Err(error) => {
                        eprintln!("Could not serialize TCP message: {error}");
                        continue;
                    }
                };
                let packet = format!("{json}\n");
                let sent = matches!(
                    timeout(WRITE_TIMEOUT, write_half.write_all(packet.as_bytes())).await,
                    Ok(Ok(()))
                );
                if !sent {
                    writer_outbox.request_close(false);
                    return;
                }
                let flushed = matches!(
                    timeout(WRITE_TIMEOUT, write_half.flush()).await,
                    Ok(Ok(()))
                );
                if !flushed {
                    writer_outbox.request_close(false);
                    return;
                }
            }

            if batch.close_after {
                let _ = timeout(WRITE_TIMEOUT, write_half.shutdown()).await;
                return;
            }
        }

        let _ = timeout(WRITE_TIMEOUT, write_half.shutdown()).await;
    });

    let mut joined: Option<JoinedSession> = None;
    let mut limits = ConnectionLimits::new();
    let mut line: Vec<u8> = Vec::new();
    let mut discarding_oversized_line = false;
    let join_started = Instant::now();

    loop {
        if outbox.is_closing() {
            break;
        }
        if joined.is_none() && join_started.elapsed() >= JOIN_TIMEOUT {
            break;
        }

        let read = timeout(
            Duration::from_millis(100),
            read_capped_line(&mut reader, &mut line, &mut discarding_oversized_line),
        )
        .await;

        let completed = match read {
            Err(_) => continue,
            Ok(Err(_)) => break,
            Ok(Ok(None)) => break,
            Ok(Ok(Some(completed))) => completed,
        };

        if !completed {
            // Oversized lines are consumed up to the newline without buffering them.
            limits.total.allow(TOTAL_RATE_LIMIT, TOTAL_RATE_WINDOW);
            outbox.send(ServerMessage::Error {
                message: "Message too large.".to_string(),
                reconnect: true,
            });
            continue;
        }

        let parsed = std::str::from_utf8(&line)
            .ok()
            .and_then(|text| serde_json::from_str::<ClientMessage>(text.trim()).ok());
        line.clear();

        let message = match parsed {
            Some(message) => message,
            None => {
                limits.total.allow(TOTAL_RATE_LIMIT, TOTAL_RATE_WINDOW);
                continue;
            }
        };

        if !limits.total.allow(TOTAL_RATE_LIMIT, TOTAL_RATE_WINDOW) {
            continue;
        }

        process_client_message(
            &state,
            id,
            &outbox,
            &mut joined,
            &mut limits,
            message,
        );
    }

    remove_client(&state, id, joined.as_ref());
    outbox.request_close(true);
    if timeout(Duration::from_secs(2), &mut writer_task).await.is_err() {
        writer_task.abort();
    }
    Ok(())
}

fn process_client_message(
    state: &ServerState,
    id: u64,
    outbox: &Outbox,
    joined: &mut Option<JoinedSession>,
    limits: &mut ConnectionLimits,
    message: ClientMessage,
) {
    match message {
        ClientMessage::Join { session_token } => {
            if joined.is_some() {
                outbox.send(ServerMessage::Error {
                    message: "This connection has already joined the game.".to_string(),
                    reconnect: true,
                });
                return;
            }

            let claims = match session::verify_session_token(
                &state.session_secret,
                session_token.trim(),
            ) {
                Ok(claims) => claims,
                Err(error) => {
                    outbox.send(ServerMessage::Error {
                        message: format!(
                            "Could not join multiplayer: {error} Please log in again."
                        ),
                        reconnect: false,
                    });
                    outbox.request_close(true);
                    return;
                }
            };

            if !is_valid_username(&claims.username) {
                outbox.send(ServerMessage::Error {
                    message: "Could not join multiplayer: the session contains an invalid username. Please log in again.".to_string(),
                    reconnect: false,
                });
                outbox.request_close(true);
                return;
            }

            let player = NetPlayer {
                id,
                username: claims.username.clone(),
                x: 0.0,
                y: 3.5,
                z: 0.0,
                rotation_y: 0.0,
                grounded: true,
                game_mode: GameMode::Lobby,
            };

            let inserted = match state.clients.lock() {
                Ok(mut clients) => {
                    clients.insert(
                        id,
                        ClientState {
                            account_id: claims.user_id,
                            player,
                            outbox: outbox.clone(),
                        },
                    );
                    true
                }
                Err(_) => false,
            };

            if !inserted {
                eprintln!("Client map lock was poisoned during join");
                return;
            }

            *joined = Some(JoinedSession {
                account_id: claims.user_id,
                username: claims.username.clone(),
            });
            state.dirty.store(true, Ordering::Release);
            outbox.send(ServerMessage::Welcome { id });
            println!("[JOIN] {} (#{}) connected", claims.username, claims.user_id);
            broadcast_info(&state.clients, &format!("{} joined the game!", claims.username));
        }
        ClientMessage::State {
            x,
            y,
            z,
            rotation_y,
            grounded,
            game_mode,
        } => {
            if joined.is_none() {
                return;
            }

            if !limits.state.allow(STATE_RATE_LIMIT, STATE_RATE_WINDOW) {
                return;
            }

            let mut changed = false;
            if let Ok(mut clients) = state.clients.lock() {
                if let Some(client) = clients.get_mut(&id) {
                    client.player.x = clamp_position(x);
                    client.player.y = clamp_position(y);
                    client.player.z = clamp_position(z);
                    client.player.rotation_y = if rotation_y.is_finite() {
                        rotation_y.clamp(-1000.0, 1000.0)
                    } else {
                        0.0
                    };
                    client.player.grounded = grounded;
                    client.player.game_mode = game_mode;
                    changed = true;
                }
            }

            if changed {
                state.dirty.store(true, Ordering::Release);
            }
        }
        ClientMessage::Chat { message } => {
            let Some(session) = joined.as_ref() else {
                return;
            };

            let muted = match state.muted.lock() {
                Ok(muted) => muted.contains(&session.account_id),
                Err(_) => false,
            };
            if muted {
                outbox.send(ServerMessage::Error {
                    message: "You are muted and cannot send chat messages.".to_string(),
                    reconnect: true,
                });
                return;
            }

            if !limits.chat.allow(CHAT_RATE_LIMIT, CHAT_RATE_WINDOW) {
                outbox.send(ServerMessage::Error {
                    message: "You are sending chat messages too quickly. Please wait a moment."
                        .to_string(),
                    reconnect: true,
                });
                return;
            }

            let clean_message = sanitize_message(&message);
            if clean_message.is_empty() {
                return;
            }

            // Chat is relayed live to connected players and is not written to logs.
            broadcast(
                &state.clients,
                &ServerMessage::Chat {
                    username: session.username.clone(),
                    message: clean_message,
                },
            );
        }
    }
}

fn remove_client(state: &ServerState, id: u64, joined: Option<&JoinedSession>) {
    let removed = match state.clients.lock() {
        Ok(mut clients) => clients.remove(&id).is_some(),
        Err(_) => false,
    };

    if removed {
        state.dirty.store(true, Ordering::Release);
    }

    if let Some(session) = joined {
        if removed {
            println!(
                "[LEAVE] {} (#{}) disconnected",
                session.username, session.account_id
            );
            broadcast_info(
                &state.clients,
                &format!("{} left the game.", session.username),
            );
        }
    }
}

fn broadcast_snapshot_if_dirty(state: &ServerState) {
    if !state.dirty.swap(false, Ordering::AcqRel) {
        return;
    }

    let (players, outboxes) = match state.clients.lock() {
        Ok(clients) => (
            clients
                .values()
                .map(|client| client.player.clone())
                .collect::<Vec<_>>(),
            clients
                .values()
                .map(|client| client.outbox.clone())
                .collect::<Vec<_>>(),
        ),
        Err(_) => {
            eprintln!("Client map lock was poisoned during snapshot");
            return;
        }
    };

    if players.is_empty() {
        return;
    }

    for outbox in outboxes {
        outbox.send_snapshot(players.clone());
    }
}

fn broadcast_info(clients: &Clients, message: &str) {
    broadcast(
        clients,
        &ServerMessage::ServerInfo {
            message: message.to_string(),
        },
    );
}

fn broadcast(clients: &Clients, message: &ServerMessage) {
    let outboxes = match clients.lock() {
        Ok(all_clients) => all_clients
            .values()
            .map(|client| client.outbox.clone())
            .collect::<Vec<_>>(),
        Err(_) => {
            eprintln!("Client map lock was poisoned during broadcast");
            return;
        }
    };

    for outbox in outboxes {
        let _ = outbox.send(message.clone());
    }
}

async fn moderate(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(request): Json<ModerateRequest>,
) -> (StatusCode, Json<ModerateResponse>) {
    let Some(expected_token) = state.admin_token.as_ref() else {
        return moderate_response(StatusCode::NOT_FOUND, false, "Not found.");
    };

    let provided_token = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .unwrap_or("");

    if !constant_time_eq(provided_token.as_bytes(), expected_token.as_bytes()) {
        return moderate_response(StatusCode::UNAUTHORIZED, false, "Unauthorized.");
    }

    match request.action.trim().to_ascii_lowercase().as_str() {
        "mute" => {
            match state.muted.lock() {
                Ok(mut muted) => {
                    muted.insert(request.user_id);
                }
                Err(_) => {
                    return moderate_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        false,
                        "Could not update moderation state.",
                    );
                }
            }
            moderate_response(
                StatusCode::OK,
                true,
                &format!("Account #{} is now muted.", request.user_id),
            )
        }
        "unmute" => {
            match state.muted.lock() {
                Ok(mut muted) => {
                    muted.remove(&request.user_id);
                }
                Err(_) => {
                    return moderate_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        false,
                        "Could not update moderation state.",
                    );
                }
            }
            moderate_response(
                StatusCode::OK,
                true,
                &format!("Account #{} is no longer muted.", request.user_id),
            )
        }
        "kick" => {
            let targets = match state.clients.lock() {
                Ok(clients) => clients
                    .values()
                    .filter(|client| client.account_id == request.user_id)
                    .map(|client| client.outbox.clone())
                    .collect::<Vec<_>>(),
                Err(_) => {
                    return moderate_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        false,
                        "Could not read connected players.",
                    );
                }
            };

            if targets.is_empty() {
                return moderate_response(
                    StatusCode::NOT_FOUND,
                    false,
                    "That account is not connected.",
                );
            }

            for outbox in &targets {
                outbox.send(ServerMessage::Error {
                    message: "You were disconnected from multiplayer by a moderator."
                        .to_string(),
                    reconnect: false,
                });
                outbox.request_close(true);
            }

            moderate_response(
                StatusCode::OK,
                true,
                &format!(
                    "Disconnected {} connection(s) for account #{}.",
                    targets.len(),
                    request.user_id
                ),
            )
        }
        _ => moderate_response(
            StatusCode::BAD_REQUEST,
            false,
            "Unknown moderation action. Use mute, unmute, or kick.",
        ),
    }
}

fn moderate_response(
    status: StatusCode,
    success: bool,
    message: &str,
) -> (StatusCode, Json<ModerateResponse>) {
    (
        status,
        Json(ModerateResponse {
            success,
            message: message.to_string(),
        }),
    )
}

fn is_valid_username(username: &str) -> bool {
    let length = username.chars().count();
    (3..=20).contains(&length)
        && username
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '_')
}

fn sanitize_message(message: &str) -> String {
    let cleaned: String = message
        .chars()
        .map(|character| if character.is_control() { ' ' } else { character })
        .take(MAX_CHAT_CHARS)
        .collect();
    cleaned.trim().to_string()
}

fn clamp_position(value: f32) -> f32 {
    if value.is_finite() {
        value.clamp(-10000.0, 10000.0)
    } else {
        0.0
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usernames_match_account_server_rules() {
        assert!(is_valid_username("Player_1"));
        assert!(!is_valid_username("ab"));
        assert!(!is_valid_username(&"a".repeat(21)));
        assert!(!is_valid_username("victim@example.com"));
        assert!(!is_valid_username("Bad Name"));
        assert!(!is_valid_username("Evil\nRow"));
    }

    #[test]
    fn chat_messages_are_trimmed_and_limited() {
        assert_eq!(sanitize_message("  hello\nworld  "), "hello world");
        assert_eq!(sanitize_message(" \n\t "), "");
        assert_eq!(sanitize_message(&"a".repeat(300)).chars().count(), 200);
    }

    #[test]
    fn rate_window_limits_within_window_and_resets_after() {
        let mut window = RateWindow::new();
        assert!(window.allow(2, Duration::from_millis(20)));
        assert!(window.allow(2, Duration::from_millis(20)));
        assert!(!window.allow(2, Duration::from_millis(20)));
        std::thread::sleep(Duration::from_millis(30));
        assert!(window.allow(2, Duration::from_millis(20)));
    }

    #[tokio::test]
    async fn capped_line_reader_discards_oversized_lines_and_recovers() {
        let oversized = "x".repeat(MAX_INCOMING_BYTES + 10);
        let valid = r#"{"Chat":{"message":"ok"}}"#;
        let input = format!("{oversized}\n{valid}\n");
        let mut reader = BufReader::new(input.as_bytes());
        let mut line = Vec::new();
        let mut discarding = false;

        assert_eq!(
            read_capped_line(&mut reader, &mut line, &mut discarding)
                .await
                .unwrap(),
            Some(false)
        );
        assert!(line.is_empty());
        assert!(!discarding);
        assert_eq!(
            read_capped_line(&mut reader, &mut line, &mut discarding)
                .await
                .unwrap(),
            Some(true)
        );
        assert_eq!(std::str::from_utf8(&line).unwrap().trim(), valid);
        line.clear();
        assert_eq!(
            read_capped_line(&mut reader, &mut line, &mut discarding)
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn outbox_coalesces_snapshots_and_flushes_close() {
        let outbox = Outbox::new();
        let make_players = |id| {
            vec![NetPlayer {
                id,
                username: "Player_1".to_string(),
                x: 0.0,
                y: 0.0,
                z: 0.0,
                rotation_y: 0.0,
                grounded: true,
                game_mode: GameMode::Lobby,
            }]
        };

        assert!(outbox.send_snapshot(make_players(1)));
        assert!(outbox.send_snapshot(make_players(2)));
        let batch = outbox.next_batch().await.expect("snapshot");
        assert_eq!(batch.messages.len(), 1);
        match &batch.messages[0] {
            ServerMessage::Snapshot { players } => assert_eq!(players[0].id, 2),
            other => panic!("unexpected message: {other:?}"),
        }
        assert!(!batch.close_after);

        assert!(outbox.send(ServerMessage::Error {
            message: "Test".to_string(),
            reconnect: false,
        }));
        outbox.request_close(true);
        let batch = outbox.next_batch().await.expect("error");
        assert_eq!(batch.messages.len(), 1);
        assert!(batch.close_after);
    }
}
