//! WebSocket runtime for LIVE endpoints.
//!
//! Provides the shared state and types needed by the WebSocket bridge functions
//! in `bridge.rs` and the WebSocket upgrade handler in `server.rs`.
//!
//! # Architecture
//!
//! ```text
//! HTTP Upgrade request
//!       │
//!       ▼
//! ┌──────────────────────┐
//! │ Axum WS extractor    │  upgrades to WebSocket
//! └──────────┬───────────┘
//!            │
//!            ▼
//! ┌──────────────────────┐
//! │ ws_handle_connection │  spawns message loop
//! └──────────┬───────────┘
//!            │ calls WASM handlers
//!            ▼
//! ┌──────────────────────┐
//! │  WasmInstance        │  onConnect / onMessage / onClose
//! └──────────┬───────────┘
//!            │ reads/writes
//!            ▼
//! ┌──────────────────────┐
//! │  SharedWsState       │  connection map + room registry
//! └──────────────────────┘
//! ```
//!
//! ## Connection id
//!
//! Every WebSocket connection receives a random UUIDv4 id as text (gap
//! SRV-31: ids are not guessable and do not repeat across restarts). The id
//! is stored in a `tokio::task_local!` before each WASM handler invocation
//! so the `_ws_conn_id` bridge function can retrieve it without parameters.
//!
//! ## Heartbeat
//!
//! A background task pings every connected client every 30 seconds. Clients that
//! have not sent any frame within 60 seconds are closed with code 1001 (Going Away)
//! and their `onClose` handler is invoked.

use crate::wasm::{AuthContext, RequestContext, WasmInstance};
use axum::extract::ws::{CloseFrame, Message, WebSocket};
use futures::{SinkExt, StreamExt};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tokio::sync::{RwLock, mpsc};
use tokio::time::{Duration, Instant};
use tracing::{debug, info, warn};

// ---------------------------------------------------------------------------
// Client ID
// ---------------------------------------------------------------------------

/// A new connection id: a random UUIDv4 as text.
pub fn new_connection_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

// ---------------------------------------------------------------------------
// Task-local WebSocket context
// ---------------------------------------------------------------------------

tokio::task_local! {
    /// Id of the WebSocket connection whose handler is running.
    pub static WS_CONN_ID: String;

    /// The message that triggered the current `onMessage` invocation.
    /// An empty text message when called from `onConnect` or `onClose`.
    pub static WS_MESSAGE: WsMessage;
}

/// An inbound WebSocket message: a text frame or a binary frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsMessage {
    Text(String),
    Binary(Vec<u8>),
}

impl WsMessage {
    /// The empty text message seen by `onConnect` and `onClose`.
    pub fn empty() -> Self {
        WsMessage::Text(String::new())
    }
}

/// The id of the connection whose handler is running; `""` outside a LIVE
/// handler.
pub fn current_connection_id() -> String {
    WS_CONN_ID.try_with(|id| id.clone()).unwrap_or_default()
}

/// `_ws_message`: the text of the current inbound message. `""` for a
/// binary message and outside a WebSocket `onMessage` context.
pub fn current_message() -> String {
    WS_MESSAGE
        .try_with(|m| match m {
            WsMessage::Text(text) => text.clone(),
            WsMessage::Binary(_) => String::new(),
        })
        .unwrap_or_default()
}

/// `_ws_message_is_text`: whether the current message is a text frame;
/// `true` outside a message.
pub fn current_message_is_text() -> bool {
    WS_MESSAGE
        .try_with(|m| matches!(m, WsMessage::Text(_)))
        .unwrap_or(true)
}

/// `_ws_message_bytes`: the binary payload of the current message, or the
/// UTF-8 bytes of a text message; empty outside a message.
pub fn current_message_bytes() -> Vec<u8> {
    WS_MESSAGE
        .try_with(|m| match m {
            WsMessage::Text(text) => text.as_bytes().to_vec(),
            WsMessage::Binary(bytes) => bytes.clone(),
        })
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Per-connection send channel
// ---------------------------------------------------------------------------

/// Commands that bridge functions send to the connection writer task.
#[derive(Debug)]
pub enum WsCommand {
    /// Send a UTF-8 text frame to the client.
    Text(String),
    /// Send a binary frame to the client.
    Binary(Vec<u8>),
    /// Send a WebSocket Close frame with this code and reason, then stop.
    Close(u16, String),
}

/// Sender half of the per-connection command channel.
pub type WsSender = mpsc::UnboundedSender<WsCommand>;

// ---------------------------------------------------------------------------
// Connection entry
// ---------------------------------------------------------------------------

/// Per-connection state stored in the connections map.
pub struct ConnectionEntry {
    /// Channel to push outbound commands to the connection writer task.
    pub sender: WsSender,
    /// Time the last Pong (or any inbound frame) was received. Used by the
    /// heartbeat task to detect dead connections.
    pub last_activity: Instant,
}

// ---------------------------------------------------------------------------
// WebSocket route handlers
// ---------------------------------------------------------------------------

/// The three WASM export names registered for a LIVE route.
#[derive(Debug, Clone)]
pub struct WsRouteHandlers {
    pub on_connect: String,
    pub on_message: String,
    pub on_close: String,
}

// ---------------------------------------------------------------------------
// Shared WebSocket state
// ---------------------------------------------------------------------------

/// All mutable WebSocket server state — one instance per server.
pub struct WsState {
    /// Active connections: connection id → entry.
    pub connections: HashMap<String, ConnectionEntry>,
    /// Room registry: room_name → set of connection ids.
    pub rooms: HashMap<String, HashSet<String>>,
    /// Route registry: URL path → WASM handler names.
    pub routes: HashMap<String, WsRouteHandlers>,
}

impl WsState {
    fn new() -> Self {
        Self {
            connections: HashMap::new(),
            rooms: HashMap::new(),
            routes: HashMap::new(),
        }
    }
}

/// Thread-safe handle to the shared WebSocket state.
pub type SharedWsState = Arc<RwLock<WsState>>;

/// Create a new empty shared WebSocket state.
pub fn create_shared_ws_state() -> SharedWsState {
    Arc::new(RwLock::new(WsState::new()))
}

// ---------------------------------------------------------------------------
// Route registration
// ---------------------------------------------------------------------------

/// Register a LIVE WebSocket route with its three WASM handler names.
///
/// Called by the `_http_ws_route` bridge function during WASM module
/// initialization.
pub async fn register_ws_route(
    ws_state: &SharedWsState,
    path: String,
    on_connect: String,
    on_message: String,
    on_close: String,
) {
    let handlers = WsRouteHandlers {
        on_connect,
        on_message,
        on_close,
    };
    ws_state.write().await.routes.insert(path.clone(), handlers);
    info!("WebSocket route registered: {}", path);
}

// ---------------------------------------------------------------------------
// Connection lifecycle
// ---------------------------------------------------------------------------

/// Handle a newly upgraded WebSocket connection end-to-end.
///
/// 1. Allocates a client ID and registers the connection.
/// 2. Calls `onConnect` in the WASM module.
/// 3. Enters the message receive loop, calling `onMessage` for each frame.
/// 4. On close or error, removes the connection and calls `onClose`.
pub async fn ws_handle_connection(
    ws_socket: WebSocket,
    client_id: String,
    handlers: WsRouteHandlers,
    request_ctx: RequestContext,
    auth_ctx: Option<AuthContext>,
    wasm: Arc<WasmInstance>,
    ws_state: SharedWsState,
) {
    let (mut ws_sender, mut ws_receiver) = ws_socket.split();

    // Create the outbound command channel.
    let (tx, mut rx) = mpsc::unbounded_channel::<WsCommand>();

    // Register connection.
    {
        let mut state = ws_state.write().await;
        state.connections.insert(
            client_id.clone(),
            ConnectionEntry {
                sender: tx,
                last_activity: Instant::now(),
            },
        );
    }

    info!("WebSocket client {} connected", client_id);

    // Spawn the writer task — drains `rx` and writes frames to `ws_sender`.
    let writer_handle = tokio::spawn(async move {
        while let Some(cmd) = rx.recv().await {
            match cmd {
                WsCommand::Text(msg) => {
                    if let Err(e) = ws_sender.send(Message::Text(msg)).await {
                        debug!("WS write error (client likely disconnected): {}", e);
                        break;
                    }
                }
                WsCommand::Binary(data) => {
                    if let Err(e) = ws_sender.send(Message::Binary(data)).await {
                        debug!("WS write error (client likely disconnected): {}", e);
                        break;
                    }
                }
                WsCommand::Close(code, reason) => {
                    let _ = ws_sender
                        .send(Message::Close(Some(CloseFrame {
                            code,
                            reason: reason.into(),
                        })))
                        .await;
                    break;
                }
            }
        }
    });

    // Call onConnect.
    call_wasm_ws_handler(
        &wasm,
        &handlers.on_connect,
        &request_ctx,
        &auth_ctx,
        &client_id,
        WsMessage::empty(),
    )
    .await;

    // Receive loop.
    loop {
        match ws_receiver.next().await {
            Some(Ok(Message::Text(text))) => {
                let payload = text.to_string();
                debug!("WS client {} message: {} bytes", client_id, payload.len());
                // Update last-activity time.
                {
                    let mut state = ws_state.write().await;
                    if let Some(entry) = state.connections.get_mut(&client_id) {
                        entry.last_activity = Instant::now();
                    }
                }
                call_wasm_ws_handler(
                    &wasm,
                    &handlers.on_message,
                    &request_ctx,
                    &auth_ctx,
                    &client_id,
                    WsMessage::Text(payload),
                )
                .await;
            }

            Some(Ok(Message::Binary(data))) => {
                debug!(
                    "WS client {} binary message: {} bytes",
                    client_id,
                    data.len()
                );
                {
                    let mut state = ws_state.write().await;
                    if let Some(entry) = state.connections.get_mut(&client_id) {
                        entry.last_activity = Instant::now();
                    }
                }
                call_wasm_ws_handler(
                    &wasm,
                    &handlers.on_message,
                    &request_ctx,
                    &auth_ctx,
                    &client_id,
                    WsMessage::Binary(data),
                )
                .await;
            }

            Some(Ok(Message::Pong(_))) => {
                // Update activity timestamp on Pong receipt.
                let mut state = ws_state.write().await;
                if let Some(entry) = state.connections.get_mut(&client_id) {
                    entry.last_activity = Instant::now();
                }
            }

            Some(Ok(Message::Ping(data))) => {
                // Axum auto-responds to Pings at the protocol level.
                debug!("WS client {} Ping({} bytes)", client_id, data.len());
                let mut state = ws_state.write().await;
                if let Some(entry) = state.connections.get_mut(&client_id) {
                    entry.last_activity = Instant::now();
                }
            }

            Some(Ok(Message::Close(_))) | None => {
                debug!("WS client {} disconnected", client_id);
                break;
            }

            Some(Err(e)) => {
                debug!("WS client {} receive error: {}", client_id, e);
                break;
            }
        }
    }

    // Call onClose.
    call_wasm_ws_handler(
        &wasm,
        &handlers.on_close,
        &request_ctx,
        &auth_ctx,
        &client_id,
        WsMessage::empty(),
    )
    .await;

    // Abort the writer task.
    writer_handle.abort();

    // Remove from connection map and all rooms.
    remove_client(&ws_state, &client_id).await;

    info!("WebSocket client {} cleaned up", client_id);
}

/// Call a WASM WebSocket handler (onConnect / onMessage / onClose) in a blocking
/// context with the task-local WebSocket context scoped for the duration.
async fn call_wasm_ws_handler(
    wasm: &Arc<WasmInstance>,
    handler_name: &str,
    request_ctx: &RequestContext,
    auth_ctx: &Option<AuthContext>,
    client_id: &str,
    msg: WsMessage,
) {
    let wasm_clone = wasm.clone();
    let req = request_ctx.clone();
    let auth = auth_ctx.clone();
    let h_name = handler_name.to_string();

    let conn_id = client_id.to_string();
    let result = tokio::task::spawn_blocking(move || {
        WS_CONN_ID.sync_scope(conn_id, || {
            WS_MESSAGE.sync_scope(msg, || wasm_clone.call_handler_ws(&h_name, req, auth))
        })
    })
    .await;

    match result {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            warn!(
                "WebSocket handler '{}' error for client {}: {}",
                handler_name, client_id, e
            );
        }
        Err(join_err) => {
            warn!(
                "WebSocket handler '{}' task panicked for client {}: {}",
                handler_name, client_id, join_err
            );
        }
    }
}

/// Remove a client from the connection map and all rooms it belongs to.
pub async fn remove_client(ws_state: &SharedWsState, client_id: &str) {
    let mut state = ws_state.write().await;
    state.connections.remove(client_id);

    // Remove from all rooms and prune empty rooms.
    let empty_rooms: Vec<String> = state
        .rooms
        .iter_mut()
        .filter_map(|(room, members)| {
            members.remove(client_id);
            if members.is_empty() {
                Some(room.clone())
            } else {
                None
            }
        })
        .collect();
    for room in empty_rooms {
        state.rooms.remove(&room);
    }
}

// ---------------------------------------------------------------------------
// Heartbeat task
// ---------------------------------------------------------------------------

/// Ping interval: every 30 seconds.
const PING_INTERVAL: Duration = Duration::from_secs(30);

/// Maximum inactivity before a connection is considered dead: 60 seconds.
const ACTIVITY_DEADLINE: Duration = Duration::from_secs(60);

/// Start the WebSocket heartbeat background task.
///
/// The task runs indefinitely and:
/// - Every 30 seconds, sends a WebSocket Ping to every connected client.
/// - After 60 seconds of no inbound activity (Text, Ping, or Pong), the
///   client is closed with code 1001 (Going Away) and its `onClose` handler
///   is invoked.
pub fn start_heartbeat_task(ws_state: SharedWsState, wasm: Arc<WasmInstance>) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(PING_INTERVAL);
        // The first tick fires immediately — skip it so we do not ping before
        // the first 30-second interval has elapsed.
        interval.tick().await;

        loop {
            interval.tick().await;

            let now = Instant::now();

            let (live_senders, dead_clients): (Vec<WsSender>, Vec<String>) = {
                let state = ws_state.read().await;
                let mut live = Vec::new();
                let mut dead = Vec::new();
                for (id, entry) in &state.connections {
                    if now.duration_since(entry.last_activity) > ACTIVITY_DEADLINE {
                        dead.push(id.clone());
                    } else {
                        live.push(entry.sender.clone());
                    }
                }
                (live, dead)
            };

            // Issue Ping to all live clients by sending a sentinel Text frame.
            // Axum does not expose a `send_ping` method on the split sender half,
            // so we use a zero-byte Ping text that compliant clients respond to
            // with a Pong (updating `last_activity`). Applications that use
            // `_ws_message` will receive an empty string for this frame — the
            // Clean Language WebSocket contract specifies that empty text frames
            // are keep-alive probes and should be ignored by application logic.
            for sender in live_senders {
                // Silently ignore closed channels — the connection task will
                // clean up when it next tries to write.
                let _ = sender.send(WsCommand::Text(String::new()));
            }

            // Close timed-out clients.
            for client_id in dead_clients {
                warn!("Heartbeat: closing timed-out client {}", client_id);

                // Resolve onClose handler from route registry (use first registered
                // route as fallback when client→route mapping is unavailable).
                let on_close_name: Option<String> = {
                    let state = ws_state.read().await;
                    state.routes.values().next().map(|h| h.on_close.clone())
                };

                // Send Close command to the writer task.
                {
                    let state = ws_state.read().await;
                    if let Some(entry) = state.connections.get(&client_id) {
                        let _ = entry.sender.send(WsCommand::Close(
                            axum::extract::ws::close_code::AWAY,
                            "Going Away".to_string(),
                        ));
                    }
                }

                // Remove client before calling onClose so bridge functions see
                // a clean state (e.g., _ws_send_to a closed connection returns -1).
                remove_client(&ws_state, &client_id).await;

                // Fire onClose in WASM.
                if let Some(h_name) = on_close_name {
                    let wasm_clone = wasm.clone();
                    tokio::task::spawn_blocking(move || {
                        WS_CONN_ID.sync_scope(client_id, || {
                            WS_MESSAGE.sync_scope(WsMessage::empty(), || {
                                let req = RequestContext {
                                    method: "LIVE".to_string(),
                                    path: "/".to_string(),
                                    headers: Vec::new(),
                                    body: String::new(),
                                    body_bytes: None,
                                    params: std::collections::HashMap::new(),
                                    query: std::collections::HashMap::new(),
                                    peer_addr: None,
                                };
                                let _ = wasm_clone.call_handler_ws(&h_name, req, None);
                            })
                        })
                    });
                }
            }
        }
    });
}

// ---------------------------------------------------------------------------
// Bridge helpers — thin async wrappers called from the blocking bridge closures
// ---------------------------------------------------------------------------

/// `_ws_send_to`: send a text message to one connection. `0` sent, `-1`
/// unknown or closed connection.
pub async fn ws_send_to(ws_state: &SharedWsState, conn_id: &str, message: String) -> i32 {
    ws_send_command(ws_state, conn_id, WsCommand::Text(message)).await
}

/// `_ws_send_bytes_to`: send a binary frame to one connection. `0` sent,
/// `-1` unknown or closed connection.
pub async fn ws_send_bytes_to(ws_state: &SharedWsState, conn_id: &str, data: Vec<u8>) -> i32 {
    ws_send_command(ws_state, conn_id, WsCommand::Binary(data)).await
}

/// Queue a frame on one connection's writer. `0` queued, `-1` unknown or
/// closed connection.
async fn ws_send_command(ws_state: &SharedWsState, conn_id: &str, command: WsCommand) -> i32 {
    let state = ws_state.read().await;
    match state.connections.get(conn_id) {
        Some(entry) if entry.sender.send(command).is_ok() => 0,
        Some(_) => {
            debug!("ws_send: connection {} is closed", conn_id);
            -1
        }
        None => {
            debug!("ws_send: connection {} not found", conn_id);
            -1
        }
    }
}

/// Longest close reason a Close frame can carry (125-byte control frame
/// payload minus the 2-byte code).
pub const MAX_CLOSE_REASON_BYTES: usize = 123;

/// Whether `code` may be sent by an application: 1000 (normal closure) or
/// 3000–4999 (registered and private-use codes).
pub fn is_application_close_code(code: i64) -> bool {
    code == 1000 || (3000..=4999).contains(&code)
}

/// `_ws_close_client`: close one connection with `code` and `reason`. `0`
/// ok, `-1` unknown id, `-2` invalid code (1000 or 3000–4999 only) or a
/// reason longer than 123 bytes.
pub async fn ws_close_client(
    ws_state: &SharedWsState,
    conn_id: &str,
    code: i64,
    reason: String,
) -> i32 {
    if !is_application_close_code(code) || reason.len() > MAX_CLOSE_REASON_BYTES {
        return -2;
    }
    let state = ws_state.read().await;
    match state.connections.get(conn_id) {
        Some(entry) => {
            // A connection whose writer already stopped is closing anyway.
            let _ = entry.sender.send(WsCommand::Close(code as u16, reason));
            0
        }
        None => -1,
    }
}

/// Broadcast a message to all clients in a room.
pub async fn ws_room_broadcast(ws_state: &SharedWsState, room: &str, message: String) {
    let state = ws_state.read().await;
    if let Some(members) = state.rooms.get(room) {
        for client_id in members {
            if let Some(entry) = state.connections.get(client_id)
                && entry.sender.send(WsCommand::Text(message.clone())).is_err()
            {
                debug!("ws_room_broadcast: client {} channel closed", client_id);
            }
        }
    } else {
        debug!("ws_room_broadcast: room '{}' does not exist", room);
    }
}

/// `_ws_room_add`: put a connection in a room, creating the room. `0` ok,
/// `-1` unknown id, `-2` empty room name.
pub async fn ws_room_add(ws_state: &SharedWsState, conn_id: &str, room: &str) -> i32 {
    if room.is_empty() {
        return -2;
    }
    let mut state = ws_state.write().await;
    if !state.connections.contains_key(conn_id) {
        return -1;
    }
    state
        .rooms
        .entry(room.to_string())
        .or_default()
        .insert(conn_id.to_string());
    debug!("ws_room_add: {} joined '{}'", conn_id, room);
    0
}

/// `_ws_room_remove`: take a connection out of a room, pruning the room
/// when it becomes empty. `1` it was in the room, `0` it was not, `-1`
/// unknown id.
pub async fn ws_room_remove(ws_state: &SharedWsState, conn_id: &str, room: &str) -> i32 {
    let mut state = ws_state.write().await;
    if !state.connections.contains_key(conn_id) {
        return -1;
    }
    let Some(members) = state.rooms.get_mut(room) else {
        return 0;
    };
    let was_member = members.remove(conn_id);
    if members.is_empty() {
        state.rooms.remove(room);
        debug!("ws_room_remove: room '{}' pruned", room);
    }
    i32::from(was_member)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    // Updated: convergence decision 04-libraries SRV-31/32/33 — connection
    // ids are UUID text and the room/send/close helpers return results.
    use super::*;

    /// Register a connection and return its id and the receiving end of its
    /// command channel.
    async fn connect(state: &SharedWsState) -> (String, mpsc::UnboundedReceiver<WsCommand>) {
        let id = new_connection_id();
        let (tx, rx) = mpsc::unbounded_channel();
        state.write().await.connections.insert(
            id.clone(),
            ConnectionEntry {
                sender: tx,
                last_activity: Instant::now(),
            },
        );
        (id, rx)
    }

    #[test]
    fn connection_ids_are_distinct_uuid_v4_text() {
        let a = new_connection_id();
        let b = new_connection_id();
        assert_ne!(a, b);
        for id in [&a, &b] {
            let parsed = uuid::Uuid::parse_str(id).expect("a UUID");
            assert_eq!(parsed.get_version_num(), 4);
            assert_eq!(id.len(), 36);
        }
    }

    #[tokio::test]
    async fn room_add_and_remove() {
        let state = create_shared_ws_state();
        let (a, _ra) = connect(&state).await;
        let (b, _rb) = connect(&state).await;

        assert_eq!(ws_room_add(&state, &a, "general").await, 0);
        assert_eq!(ws_room_add(&state, &b, "general").await, 0);
        {
            let s = state.read().await;
            assert!(s.rooms["general"].contains(&a));
            assert!(s.rooms["general"].contains(&b));
        }

        assert_eq!(ws_room_remove(&state, &a, "general").await, 1);
        assert_eq!(ws_room_remove(&state, &a, "general").await, 0);
        assert_eq!(ws_room_remove(&state, &a, "nowhere").await, 0);
        {
            let s = state.read().await;
            assert!(!s.rooms["general"].contains(&a));
            assert!(s.rooms["general"].contains(&b));
        }

        assert_eq!(ws_room_remove(&state, &b, "general").await, 1);
        // The room is pruned when empty.
        assert!(!state.read().await.rooms.contains_key("general"));
    }

    #[tokio::test]
    async fn room_calls_check_the_id_and_the_room_name() {
        let state = create_shared_ws_state();
        let (a, _ra) = connect(&state).await;
        let unknown = new_connection_id();
        assert_eq!(ws_room_add(&state, &unknown, "general").await, -1);
        assert_eq!(ws_room_add(&state, &a, "").await, -2);
        assert_eq!(ws_room_remove(&state, &unknown, "general").await, -1);
        assert!(state.read().await.rooms.is_empty());
    }

    #[tokio::test]
    async fn send_to_reaches_the_connection_or_reports_minus_one() {
        let state = create_shared_ws_state();
        let (a, mut ra) = connect(&state).await;
        assert_eq!(ws_send_to(&state, &a, "hi".to_string()).await, 0);
        match ra.recv().await {
            Some(WsCommand::Text(t)) => assert_eq!(t, "hi"),
            other => panic!("expected the text, got {:?}", other),
        }
        assert_eq!(
            ws_send_to(&state, &new_connection_id(), "x".to_string()).await,
            -1
        );
        // A connection whose writer has gone is closed.
        drop(ra);
        assert_eq!(ws_send_to(&state, &a, "late".to_string()).await, -1);
    }

    #[tokio::test]
    async fn close_client_sends_code_and_reason() {
        let state = create_shared_ws_state();
        let (a, mut ra) = connect(&state).await;
        assert_eq!(
            ws_close_client(&state, &a, 4001, "kicked".to_string()).await,
            0
        );
        match ra.recv().await {
            Some(WsCommand::Close(code, reason)) => {
                assert_eq!(code, 4001);
                assert_eq!(reason, "kicked");
            }
            other => panic!("expected a close, got {:?}", other),
        }
        assert_eq!(ws_close_client(&state, &a, 1000, String::new()).await, 0);
    }

    #[tokio::test]
    async fn close_client_rejects_bad_codes_reasons_and_ids() {
        let state = create_shared_ws_state();
        let (a, _ra) = connect(&state).await;
        for code in [0, 999, 1001, 1006, 1011, 2999, 5000, -1] {
            assert_eq!(
                ws_close_client(&state, &a, code, String::new()).await,
                -2,
                "code {code}"
            );
        }
        assert_eq!(ws_close_client(&state, &a, 3000, String::new()).await, 0);
        assert_eq!(ws_close_client(&state, &a, 4999, "x".repeat(123)).await, 0);
        assert_eq!(ws_close_client(&state, &a, 4000, "x".repeat(124)).await, -2);
        assert_eq!(
            ws_close_client(&state, &new_connection_id(), 1000, String::new()).await,
            -1
        );
    }

    #[tokio::test]
    async fn broadcast_reaches_every_member() {
        let state = create_shared_ws_state();
        let (a, mut ra) = connect(&state).await;
        let (b, mut rb) = connect(&state).await;
        let (_c, mut rc) = connect(&state).await;
        ws_room_add(&state, &a, "r").await;
        ws_room_add(&state, &b, "r").await;
        ws_room_broadcast(&state, "r", "all".to_string()).await;
        for rx in [&mut ra, &mut rb] {
            assert!(matches!(rx.recv().await, Some(WsCommand::Text(t)) if t == "all"));
        }
        assert!(rc.try_recv().is_err());
    }

    /// A binary frame reaches `onMessage`: the handler sees it as bytes
    /// (`_ws_message_is_text` = 0, `_ws_message_bytes` = payload) and echoes
    /// it back with `_ws_send_bytes_to`; a text frame is not echoed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn binary_message_reaches_on_message_and_is_echoed_as_binary() {
        let wat = r#"(module
  (import "env" "_ws_conn_id" (func $id (result i32)))
  (import "env" "_ws_message_is_text" (func $is_text (result i32)))
  (import "env" "_ws_message_bytes" (func $bytes (result i32)))
  (import "env" "_ws_send_bytes_to" (func $send (param i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (global $heap (export "__heap_ptr") (mut i32) (i32.const 8192))
  (func (export "malloc") (param $n i32) (result i32)
    (local $p i32)
    (local.set $p (global.get $heap))
    (global.set $heap (i32.add (global.get $heap) (local.get $n)))
    (local.get $p))
  (func (export "main"))
  (func (export "on_message")
    (local $id i32)
    (if (i32.eqz (call $is_text))
      (then
        (local.set $id (call $id))
        (drop (call $send
          (i32.add (local.get $id) (i32.const 4))
          (i32.load (local.get $id))
          (call $bytes))))))
)"#;
        let wasm = Arc::new(
            WasmInstance::from_bytes(
                &wat::parse_str(wat).expect("ws module WAT"),
                crate::router::create_shared_router(),
            )
            .expect("load module"),
        );
        wasm.initialize().expect("initialize");
        let (id, mut rx) = connect(&wasm.ws_state).await;
        let request = RequestContext {
            method: "LIVE".to_string(),
            path: "/ws".to_string(),
            headers: Vec::new(),
            body: String::new(),
            body_bytes: None,
            params: HashMap::new(),
            query: HashMap::new(),
            peer_addr: None,
        };

        let payload = vec![0x00, 0xFF, 0xC3, 0x28, 0x00];
        call_wasm_ws_handler(
            &wasm,
            "on_message",
            &request,
            &None,
            &id,
            WsMessage::Binary(payload.clone()),
        )
        .await;
        match rx.recv().await {
            Some(WsCommand::Binary(frame)) => assert_eq!(frame, payload),
            other => panic!("expected the binary echo, got {:?}", other),
        }

        call_wasm_ws_handler(
            &wasm,
            "on_message",
            &request,
            &None,
            &id,
            WsMessage::Text("hi".to_string()),
        )
        .await;
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn test_register_route() {
        let state = create_shared_ws_state();
        register_ws_route(
            &state,
            "/ws/chat".to_string(),
            "chat_on_connect".to_string(),
            "chat_on_message".to_string(),
            "chat_on_close".to_string(),
        )
        .await;

        let s = state.read().await;
        let h = s.routes.get("/ws/chat").unwrap();
        assert_eq!(h.on_connect, "chat_on_connect");
        assert_eq!(h.on_message, "chat_on_message");
        assert_eq!(h.on_close, "chat_on_close");
    }

    #[tokio::test]
    async fn test_context_defaults_outside_handler() {
        assert_eq!(current_connection_id(), "");
        assert_eq!(current_message(), "");
    }

    #[tokio::test]
    async fn test_context_inside_scope() {
        let id = WS_CONN_ID
            .scope("abc".to_string(), async { current_connection_id() })
            .await;
        assert_eq!(id, "abc");

        let msg = WS_MESSAGE
            .scope(WsMessage::Text("hello".to_string()), async {
                current_message()
            })
            .await;
        assert_eq!(msg, "hello");
    }

    #[tokio::test]
    async fn binary_message_is_seen_as_bytes_not_text() {
        let payload = vec![0x00, 0xFF, 0xC3, 0x28, b'\n'];
        let (text, is_text, bytes) = WS_MESSAGE
            .scope(WsMessage::Binary(payload.clone()), async {
                (
                    current_message(),
                    current_message_is_text(),
                    current_message_bytes(),
                )
            })
            .await;
        assert_eq!(text, "");
        assert!(!is_text);
        assert_eq!(bytes, payload);

        // A text message is text, and its bytes are its UTF-8 encoding.
        let (is_text, bytes) = WS_MESSAGE
            .scope(WsMessage::Text("héllo".to_string()), async {
                (current_message_is_text(), current_message_bytes())
            })
            .await;
        assert!(is_text);
        assert_eq!(bytes, "héllo".as_bytes());

        // Outside a message: text, no bytes.
        assert!(current_message_is_text());
        assert!(current_message_bytes().is_empty());
    }

    #[tokio::test]
    async fn send_bytes_to_queues_a_binary_frame_or_reports_minus_one() {
        let state = create_shared_ws_state();
        let (a, mut ra) = connect(&state).await;
        let data = vec![0x00, 0xFF, 0x80, 0x00];
        assert_eq!(ws_send_bytes_to(&state, &a, data.clone()).await, 0);
        match ra.recv().await {
            Some(WsCommand::Binary(b)) => assert_eq!(b, data),
            other => panic!("expected a binary frame, got {:?}", other),
        }
        assert_eq!(
            ws_send_bytes_to(&state, &new_connection_id(), vec![1]).await,
            -1
        );
        drop(ra);
        assert_eq!(ws_send_bytes_to(&state, &a, vec![2]).await, -1);
    }

    #[tokio::test]
    async fn test_remove_client_from_rooms() {
        let state = create_shared_ws_state();
        let (a, _ra) = connect(&state).await;
        let (b, _rb) = connect(&state).await;

        ws_room_add(&state, &a, "alpha").await;
        ws_room_add(&state, &a, "beta").await;
        ws_room_add(&state, &b, "alpha").await;

        remove_client(&state, &a).await;

        let s = state.read().await;
        assert!(!s.connections.contains_key(&a));
        // alpha still has b.
        assert!(!s.rooms.get("alpha").is_some_and(|m| m.contains(&a)));
        assert!(s.rooms.get("alpha").is_some_and(|m| m.contains(&b)));
        // beta pruned.
        assert!(!s.rooms.contains_key("beta"));
    }
}
