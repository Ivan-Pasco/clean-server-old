//! HTTP Client Host Functions
//!
//! Provides HTTP client operations for WASM modules:
//! - http_get, http_post, http_put, http_patch, http_delete
//! - Various helper functions for headers, JSON, forms, etc.
//!
//! All functions are generic over `WasmStateCore` to work with any runtime.

use super::helpers::{read_raw_string, write_string_to_caller};
use super::state::WasmStateCore;
use crate::error::BridgeResult;
use crate::HttpBridge;
use serde_json::json;
use std::cell::RefCell;
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::{debug, error};
use wasmtime::{Caller, Linker};

/// Per-thread HTTP client configuration set by http_set_* functions
#[allow(dead_code)]
struct HttpClientConfig {
    timeout_ms: u64,
    user_agent: Option<String>,
    max_redirects: usize,
    cookies_enabled: bool,
}

impl Default for HttpClientConfig {
    fn default() -> Self {
        Self {
            timeout_ms: 30000,
            user_agent: None,
            max_redirects: 10,
            cookies_enabled: false,
        }
    }
}

/// Captured info from the last HTTP response
struct HttpLastResponse {
    status_code: i32,
    headers_json: String,
    body: String,
}

impl Default for HttpLastResponse {
    fn default() -> Self {
        // headers_json is "" (not "{}") before any request has run so that
        // http.getResponseHeaders() returns an empty string, matching the
        // Layer 2 canary contract (CANARY-HTTP-RESP-HEADERS-INIT-001). A
        // real response overwrites this via store_last_response(), which
        // still stores the JSON object (or "{}" when the bridge omits a
        // headers field) as expected by get_response_header().
        Self {
            status_code: 0,
            headers_json: String::new(),
            body: String::new(),
        }
    }
}

// Thread-local HTTP bridge for simple operations
// For more complex scenarios, this could be part of state
thread_local! {
    static HTTP_BRIDGE: Arc<RwLock<HttpBridge>> = Arc::new(RwLock::new(HttpBridge::new()));
    static HTTP_CONFIG: RefCell<HttpClientConfig> = RefCell::new(HttpClientConfig::default());
    static HTTP_LAST_RESPONSE: RefCell<HttpLastResponse> = RefCell::new(HttpLastResponse::default());
}

/// Build request headers JSON including user_agent from config
fn build_request_headers(extra_headers: Option<serde_json::Value>) -> serde_json::Value {
    HTTP_CONFIG.with(|config| {
        let config = config.borrow();
        let mut headers = match extra_headers {
            Some(serde_json::Value::Object(m)) => m,
            _ => serde_json::Map::new(),
        };
        if let Some(ref ua) = config.user_agent {
            headers
                .entry("User-Agent")
                .or_insert_with(|| serde_json::Value::String(ua.clone()));
        }
        serde_json::Value::Object(headers)
    })
}

/// Get the configured timeout in ms
fn get_timeout_ms() -> u64 {
    HTTP_CONFIG.with(|config| config.borrow().timeout_ms)
}

/// Get the configured max redirects
fn get_max_redirects() -> usize {
    HTTP_CONFIG.with(|config| config.borrow().max_redirects)
}

/// Store the last HTTP response info from a bridge response
fn store_last_response(result: &serde_json::Value) {
    HTTP_LAST_RESPONSE.with(|last| {
        let mut last = last.borrow_mut();
        if let Some(data) = result.get("data") {
            last.status_code = data.get("status").and_then(|s| s.as_i64()).unwrap_or(0) as i32;
            last.headers_json = data
                .get("headers")
                .map(|h| h.to_string())
                .unwrap_or_else(|| "{}".to_string());
            last.body = data
                .get("body")
                .and_then(|b| b.as_str())
                .unwrap_or("")
                .to_string();
        }
    });
}

/// What a request function hands back from a response.
#[derive(Clone, Copy)]
enum ResponsePart {
    /// The response body (GET, POST, ...).
    Body,
    /// The response headers as a JSON object (HEAD, OPTIONS).
    Headers,
}

/// The failure result of every `http_*` request function: the null string
/// pointer. It is returned when no response arrived (refused connection,
/// DNS failure, timeout, invalid URL, too many redirects); an HTTP error
/// status (404, 500, ...) is a response and returns its body. Address 0
/// reads as `""`, and the compiler checks the call's result for 0 to raise
/// the failure that `onError` handles (HOST_BRIDGE.md § HTTP Client,
/// decision ERR-13).
pub const HTTP_FAILURE: i32 = 0;

/// Turn a bridge reply into the function's result: the requested part of
/// the response, or `HTTP_FAILURE` (logged) when the request failed.
fn respond<S: WasmStateCore>(
    caller: &mut Caller<'_, S>,
    function: &str,
    result: anyhow::Result<serde_json::Value>,
    part: ResponsePart,
) -> i32 {
    match result {
        Ok(v) if v.get("ok").and_then(|ok| ok.as_bool()) == Some(true) => {
            store_last_response(&v);
            let data = v.get("data");
            let text = match part {
                ResponsePart::Body => data
                    .and_then(|d| d.get("body"))
                    .and_then(|b| b.as_str())
                    .unwrap_or("")
                    .to_string(),
                ResponsePart::Headers => data
                    .and_then(|d| d.get("headers"))
                    .map(|h| h.to_string())
                    .unwrap_or_else(|| "{}".to_string()),
            };
            write_string_to_caller(caller, &text)
        }
        Ok(v) => {
            clear_last_response();
            error!(
                "{}: request failed: {}",
                function,
                v.pointer("/err/message")
                    .and_then(|m| m.as_str())
                    .unwrap_or("no response")
            );
            HTTP_FAILURE
        }
        Err(e) => {
            clear_last_response();
            error!("{}: request failed: {}", function, e);
            HTTP_FAILURE
        }
    }
}

/// Forget the previous response after a failed request, so
/// `http_get_response_code` reads 0 rather than an older status.
fn clear_last_response() {
    HTTP_LAST_RESPONSE.with(|last| *last.borrow_mut() = HttpLastResponse::default());
}

/// Register all HTTP client functions with the linker
pub fn register_functions<S: WasmStateCore>(linker: &mut Linker<S>) -> BridgeResult<()> {
    // =========================================
    // HTTP GET
    // =========================================

    linker.func_wrap(
        "env",
        "http_get",
        |mut caller: Caller<'_, S>, url_ptr: i32, url_len: i32| -> i32 {
            let url = match read_raw_string(&mut caller, url_ptr, url_len) {
                Some(s) => s,
                None => {
                    error!("http_get: Failed to read URL");
                    return write_string_to_caller(&mut caller, "");
                }
            };

            debug!("http_get: url={}", url);

            let timeout = get_timeout_ms();
            let max_redirects = get_max_redirects();
            let headers = build_request_headers(None);

            let result = HTTP_BRIDGE.with(|bridge| {
                let bridge = bridge.clone();
                tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(async {
                        let mut b = bridge.write().await;
                        b.call("request", json!({ "method": "GET", "url": url, "headers": headers, "timeout": timeout, "max_redirects": max_redirects })).await
                    })
                })
            });

            respond(&mut caller, "http_get", result, ResponsePart::Body)
        },
    )?;

    // =========================================
    // HTTP POST
    // =========================================

    linker.func_wrap(
        "env",
        "http_post",
        |mut caller: Caller<'_, S>,
         url_ptr: i32,
         url_len: i32,
         body_ptr: i32,
         body_len: i32|
         -> i32 {
            let url = match read_raw_string(&mut caller, url_ptr, url_len) {
                Some(s) => s,
                None => return write_string_to_caller(&mut caller, ""),
            };

            let body = read_raw_string(&mut caller, body_ptr, body_len).unwrap_or_default();

            debug!("http_post: url={}", url);

            let timeout = get_timeout_ms();
            let max_redirects = get_max_redirects();
            let headers = build_request_headers(None);

            let result = HTTP_BRIDGE.with(|bridge| {
                let bridge = bridge.clone();
                tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(async {
                        let mut b = bridge.write().await;
                        b.call("request", json!({ "method": "POST", "url": url, "body": body, "headers": headers, "timeout": timeout, "max_redirects": max_redirects })).await
                    })
                })
            });

            respond(&mut caller, "http_post", result, ResponsePart::Body)
        },
    )?;

    // =========================================
    // HTTP PUT
    // =========================================

    linker.func_wrap(
        "env",
        "http_put",
        |mut caller: Caller<'_, S>,
         url_ptr: i32,
         url_len: i32,
         body_ptr: i32,
         body_len: i32|
         -> i32 {
            let url = match read_raw_string(&mut caller, url_ptr, url_len) {
                Some(s) => s,
                None => return write_string_to_caller(&mut caller, ""),
            };

            let body = read_raw_string(&mut caller, body_ptr, body_len).unwrap_or_default();

            debug!("http_put: url={}", url);

            let timeout = get_timeout_ms();
            let max_redirects = get_max_redirects();
            let headers = build_request_headers(None);

            let result = HTTP_BRIDGE.with(|bridge| {
                let bridge = bridge.clone();
                tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(async {
                        let mut b = bridge.write().await;
                        b.call("request", json!({ "method": "PUT", "url": url, "body": body, "headers": headers, "timeout": timeout, "max_redirects": max_redirects })).await
                    })
                })
            });

            respond(&mut caller, "http_put", result, ResponsePart::Body)
        },
    )?;

    // =========================================
    // HTTP PATCH
    // =========================================

    linker.func_wrap(
        "env",
        "http_patch",
        |mut caller: Caller<'_, S>,
         url_ptr: i32,
         url_len: i32,
         body_ptr: i32,
         body_len: i32|
         -> i32 {
            let url = match read_raw_string(&mut caller, url_ptr, url_len) {
                Some(s) => s,
                None => return write_string_to_caller(&mut caller, ""),
            };

            let body = read_raw_string(&mut caller, body_ptr, body_len).unwrap_or_default();

            debug!("http_patch: url={}", url);

            let timeout = get_timeout_ms();
            let max_redirects = get_max_redirects();
            let headers = build_request_headers(None);

            let result = HTTP_BRIDGE.with(|bridge| {
                let bridge = bridge.clone();
                tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(async {
                        let mut b = bridge.write().await;
                        b.call("request", json!({ "method": "PATCH", "url": url, "body": body, "headers": headers, "timeout": timeout, "max_redirects": max_redirects })).await
                    })
                })
            });

            respond(&mut caller, "http_patch", result, ResponsePart::Body)
        },
    )?;

    // =========================================
    // HTTP DELETE
    // =========================================

    linker.func_wrap(
        "env",
        "http_delete",
        |mut caller: Caller<'_, S>, url_ptr: i32, url_len: i32| -> i32 {
            let url = match read_raw_string(&mut caller, url_ptr, url_len) {
                Some(s) => s,
                None => return write_string_to_caller(&mut caller, ""),
            };

            debug!("http_delete: url={}", url);

            let timeout = get_timeout_ms();
            let max_redirects = get_max_redirects();
            let headers = build_request_headers(None);

            let result = HTTP_BRIDGE.with(|bridge| {
                let bridge = bridge.clone();
                tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(async {
                        let mut b = bridge.write().await;
                        b.call("request", json!({ "method": "DELETE", "url": url, "headers": headers, "timeout": timeout, "max_redirects": max_redirects })).await
                    })
                })
            });

            respond(&mut caller, "http_delete", result, ResponsePart::Body)
        },
    )?;

    // =========================================
    // HTTP HEAD
    // =========================================

    linker.func_wrap(
        "env",
        "http_head",
        |mut caller: Caller<'_, S>, url_ptr: i32, url_len: i32| -> i32 {
            let url = match read_raw_string(&mut caller, url_ptr, url_len) {
                Some(s) => s,
                None => return write_string_to_caller(&mut caller, ""),
            };

            debug!("http_head: url={}", url);

            let timeout = get_timeout_ms();
            let max_redirects = get_max_redirects();
            let req_headers = build_request_headers(None);

            let result = HTTP_BRIDGE.with(|bridge| {
                let bridge = bridge.clone();
                tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(async {
                        let mut b = bridge.write().await;
                        b.call("request", json!({ "method": "HEAD", "url": url, "headers": req_headers, "timeout": timeout, "max_redirects": max_redirects })).await
                    })
                })
            });

            respond(&mut caller, "http_head", result, ResponsePart::Headers)
        },
    )?;

    // =========================================
    // HTTP OPTIONS
    // =========================================

    linker.func_wrap(
        "env",
        "http_options",
        |mut caller: Caller<'_, S>, url_ptr: i32, url_len: i32| -> i32 {
            let url = match read_raw_string(&mut caller, url_ptr, url_len) {
                Some(s) => s,
                None => return write_string_to_caller(&mut caller, ""),
            };

            debug!("http_options: url={}", url);

            let timeout = get_timeout_ms();
            let max_redirects = get_max_redirects();
            let req_headers = build_request_headers(None);

            let result = HTTP_BRIDGE.with(|bridge| {
                let bridge = bridge.clone();
                tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(async {
                        let mut b = bridge.write().await;
                        b.call("request", json!({ "method": "OPTIONS", "url": url, "headers": req_headers, "timeout": timeout, "max_redirects": max_redirects })).await
                    })
                })
            });

            respond(&mut caller, "http_options", result, ResponsePart::Headers)
        },
    )?;

    // =========================================
    // HTTP POST JSON
    // =========================================

    linker.func_wrap(
        "env",
        "http_post_json",
        |mut caller: Caller<'_, S>,
         url_ptr: i32,
         url_len: i32,
         json_ptr: i32,
         json_len: i32|
         -> i32 {
            let url = match read_raw_string(&mut caller, url_ptr, url_len) {
                Some(s) => s,
                None => return write_string_to_caller(&mut caller, ""),
            };

            let json_body = read_raw_string(&mut caller, json_ptr, json_len).unwrap_or_default();

            debug!("http_post_json: url={}", url);

            let timeout = get_timeout_ms();
            let max_redirects = get_max_redirects();
            let headers =
                build_request_headers(Some(json!({ "Content-Type": "application/json" })));

            let result = HTTP_BRIDGE.with(|bridge| {
                let bridge = bridge.clone();
                tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(async {
                        let mut b = bridge.write().await;
                        b.call(
                            "request",
                            json!({
                                "method": "POST",
                                "url": url,
                                "body": json_body,
                                "headers": headers,
                                "timeout": timeout,
                                "max_redirects": max_redirects
                            }),
                        )
                        .await
                    })
                })
            });

            respond(&mut caller, "http_post_json", result, ResponsePart::Body)
        },
    )?;

    // =========================================
    // HTTP HELPER FUNCTIONS
    // =========================================

    // http_set_user_agent - Store user agent in per-thread config
    linker.func_wrap(
        "env",
        "http_set_user_agent",
        |mut caller: Caller<'_, S>, ua_ptr: i32, ua_len: i32| {
            let ua = read_raw_string(&mut caller, ua_ptr, ua_len).unwrap_or_default();
            debug!("http_set_user_agent: {}", ua);
            HTTP_CONFIG.with(|config| {
                config.borrow_mut().user_agent = if ua.is_empty() { None } else { Some(ua) };
            });
        },
    )?;

    // http_set_timeout - Store timeout in per-thread config
    linker.func_wrap(
        "env",
        "http_set_timeout",
        |_: Caller<'_, S>, timeout_ms: i64| {
            let ms = if timeout_ms <= 0 {
                30000
            } else {
                timeout_ms.unsigned_abs()
            };
            debug!("http_set_timeout: {}ms", ms);
            HTTP_CONFIG.with(|config| {
                config.borrow_mut().timeout_ms = ms;
            });
        },
    )?;

    // http_set_max_redirects - Store max redirects in per-thread config
    linker.func_wrap(
        "env",
        "http_set_max_redirects",
        |_: Caller<'_, S>, max: i64| {
            let max = if max < 0 {
                10
            } else {
                usize::try_from(max).unwrap_or(usize::MAX)
            };
            debug!("http_set_max_redirects: {}", max);
            HTTP_CONFIG.with(|config| {
                config.borrow_mut().max_redirects = max;
            });
        },
    )?;

    // http_enable_cookies - Store cookies flag in per-thread config
    linker.func_wrap(
        "env",
        "http_enable_cookies",
        |_: Caller<'_, S>, enable: i32| {
            let enabled = enable != 0;
            debug!("http_enable_cookies: {}", enabled);
            HTTP_CONFIG.with(|config| {
                config.borrow_mut().cookies_enabled = enabled;
            });
        },
    )?;

    // http_get_response_code - Return status code from the last HTTP response
    linker.func_wrap("env", "http_get_response_code", |_: Caller<'_, S>| -> i64 {
        HTTP_LAST_RESPONSE.with(|last| i64::from(last.borrow().status_code))
    })?;

    // http_get_response_headers - Return headers JSON string from the last HTTP response
    linker.func_wrap(
        "env",
        "http_get_response_headers",
        |mut caller: Caller<'_, S>| -> i32 {
            let headers = HTTP_LAST_RESPONSE.with(|last| last.borrow().headers_json.clone());
            write_string_to_caller(&mut caller, &headers)
        },
    )?;

    // http_get_response_header(name) -> ptr — single header value, case-insensitive, "" if absent
    linker.func_wrap(
        "env",
        "http_get_response_header",
        |mut caller: Caller<'_, S>, name_ptr: i32, name_len: i32| -> i32 {
            let name = read_raw_string(&mut caller, name_ptr, name_len).unwrap_or_default();
            let lname = name.to_ascii_lowercase();
            let headers_json = HTTP_LAST_RESPONSE.with(|last| last.borrow().headers_json.clone());
            let value = match serde_json::from_str::<serde_json::Value>(&headers_json) {
                Ok(serde_json::Value::Object(map)) => map
                    .iter()
                    .find(|(k, _)| k.to_ascii_lowercase() == lname)
                    .and_then(|(_, v)| v.as_str().map(|s| s.to_string()))
                    .unwrap_or_default(),
                _ => String::new(),
            };
            write_string_to_caller(&mut caller, &value)
        },
    )?;

    // http_get_response_body - Return body string from the last HTTP response
    linker.func_wrap(
        "env",
        "http_get_response_body",
        |mut caller: Caller<'_, S>| -> i32 {
            let body = HTTP_LAST_RESPONSE.with(|last| last.borrow().body.clone());
            write_string_to_caller(&mut caller, &body)
        },
    )?;

    // http_encode_url - percent-encode a string per RFC 3986 (unreserved set).
    // Space becomes %20, NOT '+'. Form-urlencoding ('+' for space) is only
    // valid inside application/x-www-form-urlencoded bodies; general URL
    // encoding for path/query components must use %20. The canary corpus
    // in the compiler (`tests/cln/canaries/http_client.cln`) asserts the
    // RFC 3986 shape as the Layer 2 contract.
    //
    // RFC 3986 unreserved characters (never encoded): A-Z a-z 0-9 - . _ ~
    linker.func_wrap(
        "env",
        "http_encode_url",
        |mut caller: Caller<'_, S>, url_ptr: i32, url_len: i32| -> i32 {
            let url = match read_raw_string(&mut caller, url_ptr, url_len) {
                Some(s) => s,
                None => return write_string_to_caller(&mut caller, ""),
            };
            const RFC3986_RESERVED: &percent_encoding::AsciiSet =
                &percent_encoding::NON_ALPHANUMERIC
                    .remove(b'-')
                    .remove(b'.')
                    .remove(b'_')
                    .remove(b'~');
            let encoded = percent_encoding::utf8_percent_encode(&url, RFC3986_RESERVED).to_string();
            write_string_to_caller(&mut caller, &encoded)
        },
    )?;

    // http_decode_url - URL-decode a string
    linker.func_wrap(
        "env",
        "http_decode_url",
        |mut caller: Caller<'_, S>, url_ptr: i32, url_len: i32| -> i32 {
            let url = match read_raw_string(&mut caller, url_ptr, url_len) {
                Some(s) => s,
                None => return write_string_to_caller(&mut caller, ""),
            };
            let decoded = url::form_urlencoded::parse(url.as_bytes())
                .map(|(k, v)| {
                    if v.is_empty() {
                        k.to_string()
                    } else {
                        format!("{}={}", k, v)
                    }
                })
                .collect::<Vec<_>>()
                .join("&");
            write_string_to_caller(&mut caller, &decoded)
        },
    )?;

    // http_build_query - Build query string from a JSON object of params, OR
    // pass through a pre-formed query string unchanged.
    //
    // Contract (canary CANARY-HTTP-BUILD-QUERY-001):
    //   * If the input parses as a JSON object, form-urlencode each key/value
    //     pair and join with '&'.
    //   * If the input is anything else — a raw query string like
    //     "a=1&b=two", a bare word, a JSON array, `null`, etc. — return the
    //     original input unchanged. This lets Clean callers hand the
    //     function either shape without a wrapper, and matches the canary
    //     assertion `http.buildQuery("a=1&b=two") == "a=1&b=two"`.
    //   * If the input pointer can't be read at all, return "".
    linker.func_wrap(
        "env",
        "http_build_query",
        |mut caller: Caller<'_, S>, params_ptr: i32, params_len: i32| -> i32 {
            let params_str = match read_raw_string(&mut caller, params_ptr, params_len) {
                Some(s) => s,
                None => return write_string_to_caller(&mut caller, ""),
            };

            // Try JSON first — only an object triggers the encoding branch.
            // Any parse failure or non-object shape falls through to the
            // identity path so pre-formed query strings pass through.
            let query = match serde_json::from_str::<serde_json::Value>(&params_str) {
                Ok(serde_json::Value::Object(obj)) => {
                    let pairs: Vec<String> = obj
                        .iter()
                        .map(|(k, v)| {
                            let val = match v {
                                serde_json::Value::String(s) => s.clone(),
                                other => other.to_string(),
                            };
                            format!(
                                "{}={}",
                                url::form_urlencoded::byte_serialize(k.as_bytes())
                                    .collect::<String>(),
                                url::form_urlencoded::byte_serialize(val.as_bytes())
                                    .collect::<String>()
                            )
                        })
                        .collect();
                    pairs.join("&")
                }
                _ => params_str,
            };

            write_string_to_caller(&mut caller, &query)
        },
    )?;

    // http_get_with_headers - GET request with custom headers merged with config
    linker.func_wrap(
        "env",
        "http_get_with_headers",
        |mut caller: Caller<'_, S>,
         url_ptr: i32,
         url_len: i32,
         headers_ptr: i32,
         headers_len: i32|
         -> i32 {
            let url = match read_raw_string(&mut caller, url_ptr, url_len) {
                Some(s) => s,
                None => return write_string_to_caller(&mut caller, ""),
            };
            let headers_json = read_raw_string(&mut caller, headers_ptr, headers_len)
                .unwrap_or_else(|| "{}".to_string());
            let parsed: serde_json::Value =
                serde_json::from_str(&headers_json).unwrap_or_default();
            let timeout = get_timeout_ms();
            let max_redirects = get_max_redirects();
            let merged_headers = build_request_headers(Some(parsed));

            let result = HTTP_BRIDGE.with(|bridge| {
                let bridge = bridge.clone();
                tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(async {
                        let mut b = bridge.write().await;
                        b.call("request", json!({ "method": "GET", "url": url, "headers": merged_headers, "timeout": timeout, "max_redirects": max_redirects })).await
                    })
                })
            });

            respond(&mut caller, "http_get_with_headers", result, ResponsePart::Body)
        },
    )?;

    // http_post_with_headers - POST request with custom headers merged with config
    linker.func_wrap(
        "env",
        "http_post_with_headers",
        |mut caller: Caller<'_, S>,
         url_ptr: i32,
         url_len: i32,
         body_ptr: i32,
         body_len: i32,
         headers_ptr: i32,
         headers_len: i32|
         -> i32 {
            let url = match read_raw_string(&mut caller, url_ptr, url_len) {
                Some(s) => s,
                None => return write_string_to_caller(&mut caller, ""),
            };
            let body = read_raw_string(&mut caller, body_ptr, body_len).unwrap_or_default();
            let headers_json = read_raw_string(&mut caller, headers_ptr, headers_len)
                .unwrap_or_else(|| "{}".to_string());
            let parsed: serde_json::Value =
                serde_json::from_str(&headers_json).unwrap_or_default();
            let timeout = get_timeout_ms();
            let max_redirects = get_max_redirects();
            let merged_headers = build_request_headers(Some(parsed));

            let result = HTTP_BRIDGE.with(|bridge| {
                let bridge = bridge.clone();
                tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(async {
                        let mut b = bridge.write().await;
                        b.call("request", json!({ "method": "POST", "url": url, "body": body, "headers": merged_headers, "timeout": timeout, "max_redirects": max_redirects })).await
                    })
                })
            });

            respond(&mut caller, "http_post_with_headers", result, ResponsePart::Body)
        },
    )?;

    // http_put_with_headers - PUT request with body and custom headers
    linker.func_wrap(
        "env",
        "http_put_with_headers",
        |mut caller: Caller<'_, S>,
         url_ptr: i32,
         url_len: i32,
         body_ptr: i32,
         body_len: i32,
         headers_ptr: i32,
         headers_len: i32|
         -> i32 {
            let url = match read_raw_string(&mut caller, url_ptr, url_len) {
                Some(s) => s,
                None => return write_string_to_caller(&mut caller, ""),
            };
            let body = read_raw_string(&mut caller, body_ptr, body_len).unwrap_or_default();
            let headers_json = read_raw_string(&mut caller, headers_ptr, headers_len)
                .unwrap_or_else(|| "{}".to_string());
            let parsed: serde_json::Value =
                serde_json::from_str(&headers_json).unwrap_or_default();
            let timeout = get_timeout_ms();
            let max_redirects = get_max_redirects();
            let merged_headers = build_request_headers(Some(parsed));

            let result = HTTP_BRIDGE.with(|bridge| {
                let bridge = bridge.clone();
                tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(async {
                        let mut b = bridge.write().await;
                        b.call("request", json!({ "method": "PUT", "url": url, "body": body, "headers": merged_headers, "timeout": timeout, "max_redirects": max_redirects })).await
                    })
                })
            });

            respond(&mut caller, "http_put_with_headers", result, ResponsePart::Body)
        },
    )?;

    // http_patch_with_headers - PATCH request with body and custom headers
    linker.func_wrap(
        "env",
        "http_patch_with_headers",
        |mut caller: Caller<'_, S>,
         url_ptr: i32,
         url_len: i32,
         body_ptr: i32,
         body_len: i32,
         headers_ptr: i32,
         headers_len: i32|
         -> i32 {
            let url = match read_raw_string(&mut caller, url_ptr, url_len) {
                Some(s) => s,
                None => return write_string_to_caller(&mut caller, ""),
            };
            let body = read_raw_string(&mut caller, body_ptr, body_len).unwrap_or_default();
            let headers_json = read_raw_string(&mut caller, headers_ptr, headers_len)
                .unwrap_or_else(|| "{}".to_string());
            let parsed: serde_json::Value =
                serde_json::from_str(&headers_json).unwrap_or_default();
            let timeout = get_timeout_ms();
            let max_redirects = get_max_redirects();
            let merged_headers = build_request_headers(Some(parsed));

            let result = HTTP_BRIDGE.with(|bridge| {
                let bridge = bridge.clone();
                tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(async {
                        let mut b = bridge.write().await;
                        b.call("request", json!({ "method": "PATCH", "url": url, "body": body, "headers": merged_headers, "timeout": timeout, "max_redirects": max_redirects })).await
                    })
                })
            });

            respond(&mut caller, "http_patch_with_headers", result, ResponsePart::Body)
        },
    )?;

    // http_delete_with_headers - DELETE request with custom headers
    linker.func_wrap(
        "env",
        "http_delete_with_headers",
        |mut caller: Caller<'_, S>,
         url_ptr: i32,
         url_len: i32,
         headers_ptr: i32,
         headers_len: i32|
         -> i32 {
            let url = match read_raw_string(&mut caller, url_ptr, url_len) {
                Some(s) => s,
                None => return write_string_to_caller(&mut caller, ""),
            };
            let headers_json = read_raw_string(&mut caller, headers_ptr, headers_len)
                .unwrap_or_else(|| "{}".to_string());
            let parsed: serde_json::Value =
                serde_json::from_str(&headers_json).unwrap_or_default();
            let timeout = get_timeout_ms();
            let max_redirects = get_max_redirects();
            let merged_headers = build_request_headers(Some(parsed));

            let result = HTTP_BRIDGE.with(|bridge| {
                let bridge = bridge.clone();
                tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(async {
                        let mut b = bridge.write().await;
                        b.call("request", json!({ "method": "DELETE", "url": url, "headers": merged_headers, "timeout": timeout, "max_redirects": max_redirects })).await
                    })
                })
            });

            respond(&mut caller, "http_delete_with_headers", result, ResponsePart::Body)
        },
    )?;

    // http_put_json
    linker.func_wrap(
        "env",
        "http_put_json",
        |mut caller: Caller<'_, S>,
         url_ptr: i32,
         url_len: i32,
         json_ptr: i32,
         json_len: i32|
         -> i32 {
            let url = match read_raw_string(&mut caller, url_ptr, url_len) {
                Some(s) => s,
                None => return write_string_to_caller(&mut caller, ""),
            };
            let json_body = read_raw_string(&mut caller, json_ptr, json_len).unwrap_or_default();
            let timeout = get_timeout_ms();
            let max_redirects = get_max_redirects();
            let headers =
                build_request_headers(Some(json!({ "Content-Type": "application/json" })));

            let result = HTTP_BRIDGE.with(|bridge| {
                let bridge = bridge.clone();
                tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(async {
                        let mut b = bridge.write().await;
                        b.call(
                            "request",
                            json!({
                                "method": "PUT",
                                "url": url,
                                "body": json_body,
                                "headers": headers,
                                "timeout": timeout,
                                "max_redirects": max_redirects
                            }),
                        )
                        .await
                    })
                })
            });

            respond(&mut caller, "http_put_json", result, ResponsePart::Body)
        },
    )?;

    // http_patch_json
    linker.func_wrap(
        "env",
        "http_patch_json",
        |mut caller: Caller<'_, S>,
         url_ptr: i32,
         url_len: i32,
         json_ptr: i32,
         json_len: i32|
         -> i32 {
            let url = match read_raw_string(&mut caller, url_ptr, url_len) {
                Some(s) => s,
                None => return write_string_to_caller(&mut caller, ""),
            };
            let json_body = read_raw_string(&mut caller, json_ptr, json_len).unwrap_or_default();
            let timeout = get_timeout_ms();
            let max_redirects = get_max_redirects();
            let headers =
                build_request_headers(Some(json!({ "Content-Type": "application/json" })));

            let result = HTTP_BRIDGE.with(|bridge| {
                let bridge = bridge.clone();
                tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(async {
                        let mut b = bridge.write().await;
                        b.call(
                            "request",
                            json!({
                                "method": "PATCH",
                                "url": url,
                                "body": json_body,
                                "headers": headers,
                                "timeout": timeout,
                                "max_redirects": max_redirects
                            }),
                        )
                        .await
                    })
                })
            });

            respond(&mut caller, "http_patch_json", result, ResponsePart::Body)
        },
    )?;

    // http_post_form
    linker.func_wrap(
        "env",
        "http_post_form",
        |mut caller: Caller<'_, S>,
         url_ptr: i32,
         url_len: i32,
         form_ptr: i32,
         form_len: i32|
         -> i32 {
            let url = match read_raw_string(&mut caller, url_ptr, url_len) {
                Some(s) => s,
                None => return write_string_to_caller(&mut caller, ""),
            };
            let form_body = read_raw_string(&mut caller, form_ptr, form_len).unwrap_or_default();
            let timeout = get_timeout_ms();
            let max_redirects = get_max_redirects();
            let headers = build_request_headers(Some(
                json!({ "Content-Type": "application/x-www-form-urlencoded" }),
            ));

            let result = HTTP_BRIDGE.with(|bridge| {
                let bridge = bridge.clone();
                tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(async {
                        let mut b = bridge.write().await;
                        b.call(
                            "request",
                            json!({
                                "method": "POST",
                                "url": url,
                                "body": form_body,
                                "headers": headers,
                                "timeout": timeout,
                                "max_redirects": max_redirects
                            }),
                        )
                        .await
                    })
                })
            });

            respond(&mut caller, "http_post_form", result, ResponsePart::Body)
        },
    )?;

    Ok(())
}

#[cfg(test)]
mod tests {
    // HTTP client tests would require mocking or real network
}
