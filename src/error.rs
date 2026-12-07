//! Error types for frame-runtime
//!
//! Provides structured error handling across all runtime components.

use thiserror::Error;

/// Main error type for the Frame runtime
#[derive(Error, Debug)]
pub enum RuntimeError {
    /// Error loading or instantiating WASM module
    #[error("WASM error: {message}")]
    Wasm {
        message: String,
        #[source]
        source: Option<anyhow::Error>,
    },

    /// Error in HTTP server operations
    #[error("Server error: {message}")]
    Server {
        message: String,
        #[source]
        source: Option<anyhow::Error>,
    },

    /// Error in route handling
    #[error("Route error: {message}")]
    Route { message: String },

    /// Error in memory operations
    #[error("Memory error: {message}")]
    Memory { message: String },

    /// Error in Host Bridge operations
    #[error("Bridge error: {namespace}::{function}: {message}")]
    Bridge {
        namespace: String,
        function: String,
        message: String,
    },

    /// Configuration error
    #[error("Configuration error: {message}")]
    Config { message: String },

    /// A handler ended because a Clean error (`error(...)` or another
    /// raised error) was not handled. The module said so through its
    /// `__raised_error` export. `message` is the error's text, `None` when
    /// it could not be read. It may reach the `handle:` error handler.
    #[error("Unhandled error in {handler}: {}", message.as_deref().unwrap_or("(message unreadable)"))]
    Raised {
        handler: String,
        message: Option<String>,
    },

    /// A handler trapped: a program bug (division by zero, out of bounds,
    /// out of memory, ...), not a raised error. Never reaches `handle:`;
    /// the details stay in the server log (gap SRV-46).
    #[error("{message}")]
    Trap { message: String },

    /// I/O error
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Generic error with context
    #[error("{context}: {message}")]
    WithContext { context: String, message: String },
}

impl RuntimeError {
    /// Create a WASM error
    pub fn wasm(message: impl Into<String>) -> Self {
        Self::Wasm {
            message: message.into(),
            source: None,
        }
    }

    /// Create a WASM error with source
    pub fn wasm_with_source(message: impl Into<String>, source: anyhow::Error) -> Self {
        Self::Wasm {
            message: message.into(),
            source: Some(source),
        }
    }

    /// Create a server error
    pub fn server(message: impl Into<String>) -> Self {
        Self::Server {
            message: message.into(),
            source: None,
        }
    }

    /// Create a server error with source
    pub fn server_with_source(message: impl Into<String>, source: anyhow::Error) -> Self {
        Self::Server {
            message: message.into(),
            source: Some(source),
        }
    }

    /// Create a route error
    pub fn route(message: impl Into<String>) -> Self {
        Self::Route {
            message: message.into(),
        }
    }

    /// Create a memory error
    pub fn memory(message: impl Into<String>) -> Self {
        Self::Memory {
            message: message.into(),
        }
    }

    /// Create a bridge error
    pub fn bridge(
        namespace: impl Into<String>,
        function: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self::Bridge {
            namespace: namespace.into(),
            function: function.into(),
            message: message.into(),
        }
    }

    /// Create a configuration error
    pub fn config(message: impl Into<String>) -> Self {
        Self::Config {
            message: message.into(),
        }
    }

    /// Add context to an error
    pub fn with_context(self, context: impl Into<String>) -> Self {
        Self::WithContext {
            context: context.into(),
            message: self.to_string(),
        }
    }
}

/// Result type alias for runtime operations
pub type RuntimeResult<T> = Result<T, RuntimeError>;

/// HTTP response error that can be returned from handlers
#[derive(Debug)]
pub struct HttpError {
    pub status: u16,
    pub message: String,
    pub details: Option<serde_json::Value>,
}

impl HttpError {
    pub fn new(status: u16, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
            details: None,
        }
    }

    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(details);
        self
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(400, message)
    }

    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(401, message)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(403, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(404, message)
    }

    pub fn internal_error(message: impl Into<String>) -> Self {
        Self::new(500, message)
    }

    /// The `err.code` for this status (SRV-I002 / SRV-I003): the standard
    /// code of each status the runtime itself answers, `HTTP_ERROR` otherwise.
    pub fn code(&self) -> &'static str {
        error_code_for_status(self.status)
    }

    /// Convert to the SRV-I002 envelope
    /// `{"ok":false,"err":{"code":CODE,"message":MESSAGE}}` (plus
    /// `err.details` when set) — the one error shape every client receives.
    pub fn to_json(&self) -> serde_json::Value {
        let mut obj = serde_json::json!({
            "ok": false,
            "err": {
                "code": self.code(),
                "message": self.message
            }
        });

        if let Some(details) = &self.details {
            obj["err"]["details"] = details.clone();
        }

        obj
    }
}

/// The client-facing message of every internal failure. The details (trap
/// kind, WASM backtrace, function names) go only to the server log.
pub const INTERNAL_ERROR_MESSAGE: &str = "Internal server error";

/// The standard `err.code` for an HTTP status (SRV-I003).
pub fn error_code_for_status(status: u16) -> &'static str {
    match status {
        400 => "VALIDATION_ERROR",
        401 => "AUTH_ERROR",
        403 => "PERMISSION_DENIED",
        404 => "NOT_FOUND",
        429 => "RATE_LIMITED",
        500 => "INTERNAL_ERROR",
        _ => "HTTP_ERROR",
    }
}

/// Build the SRV-I002 error body `{"ok":false,"err":{"code","message"}}` as
/// text.
pub fn error_envelope(code: &str, message: &str) -> String {
    serde_json::json!({
        "ok": false,
        "err": {"code": code, "message": message}
    })
    .to_string()
}

impl From<RuntimeError> for HttpError {
    /// Only a missing route keeps its message (it names the client's own
    /// path). Every other runtime failure becomes a generic 500: trap text
    /// and backtraces never reach the client.
    fn from(err: RuntimeError) -> Self {
        match err {
            RuntimeError::Route { message } => HttpError::not_found(message),
            _ => HttpError::internal_error(INTERNAL_ERROR_MESSAGE),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_error_messages() {
        let err = RuntimeError::wasm("Failed to load module");
        assert!(err.to_string().contains("Failed to load module"));

        let err = RuntimeError::route("No handler for /api/users");
        assert!(err.to_string().contains("/api/users"));

        let err = RuntimeError::bridge("db", "query", "Connection refused");
        assert!(err.to_string().contains("db::query"));
    }

    #[test]
    fn test_http_error_json() {
        let err = HttpError::not_found("User not found");
        let json = err.to_json();

        assert_eq!(json["ok"], false);
        assert_eq!(json["err"]["code"], "NOT_FOUND");
        assert_eq!(json["err"]["message"], "User not found");
        assert!(json.get("error").is_none());
    }

    #[test]
    fn test_wasm_failure_becomes_generic_500() {
        let runtime_err = RuntimeError::wasm(
            "Handler __route_get_x failed: wasm trap: integer divide by zero — \
             error while executing at wasm backtrace: 0: 0x1a2b - __route_get_x",
        );
        let http_err: HttpError = runtime_err.into();
        assert_eq!(http_err.status, 500);
        let body = http_err.to_json().to_string();
        assert!(!body.contains("backtrace"), "{}", body);
        assert!(!body.contains("__route_get_x"), "{}", body);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["ok"], false);
        assert_eq!(v["err"]["code"], "INTERNAL_ERROR");
        assert_eq!(v["err"]["message"], INTERNAL_ERROR_MESSAGE);
    }

    #[test]
    fn test_error_envelope_shape() {
        let v: serde_json::Value =
            serde_json::from_str(&error_envelope("RATE_LIMITED", "Too many requests")).unwrap();
        assert_eq!(v["ok"], false);
        assert_eq!(v["err"]["code"], "RATE_LIMITED");
        assert_eq!(v["err"]["message"], "Too many requests");
    }

    #[test]
    fn test_runtime_to_http_error() {
        let runtime_err = RuntimeError::route("Not found");
        let http_err: HttpError = runtime_err.into();
        assert_eq!(http_err.status, 404);
    }
}
