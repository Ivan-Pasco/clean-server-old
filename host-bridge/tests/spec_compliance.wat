;; Spec Compliance Contract for Clean Language Host Bridge
;;
;; This WAT module declares ALL host function imports with their exact
;; WASM signatures as defined in HOST_BRIDGE.md. If the host bridge
;; implementation changes a function signature, this module will fail
;; to instantiate and the spec_compliance test will break.
;;
;; HOW TO UPDATE:
;; 1. First update the HOST_BRIDGE.md spec document
;; 2. Then update this WAT file to match
;; 3. Then update the host bridge implementation
;; 4. Run cargo test to verify everything matches
;;
;; DO NOT modify this file to make a test pass without also
;; updating HOST_BRIDGE.md - this file IS the machine-checkable spec.

(module
  ;; =========================================
  ;; CONSOLE I/O (16 functions)
  ;; =========================================
  (import "env" "print" (func (param i32 i32)))
  (import "env" "printl" (func (param i32 i32)))
  (import "env" "print_string" (func (param i32 i32)))
  (import "env" "print_integer" (func (param i64)))
  (import "env" "print_float" (func (param f64)))
  (import "env" "print_boolean" (func (param i32)))
  (import "env" "console_log" (func (param i32 i32)))
  (import "env" "console_error" (func (param i32 i32)))
  (import "env" "console_warn" (func (param i32 i32)))
  (import "env" "input" (func (param i32) (result i32)))
  (import "env" "console_input" (func (param i32) (result i32)))
  (import "env" "input_integer" (func (param i32) (result i64)))
  (import "env" "input_float" (func (param i32) (result f64)))
  (import "env" "input_yesno" (func (param i32) (result i32)))
  (import "env" "input_range" (func (param i32 i32 i64 i64) (result i64)))
  ;; Runtime error handler every compiled module imports: length-prefixed
  ;; message pointer, logs to stderr, returns 0.
  (import "env" "error" (func (param i32) (result i32)))

  ;; =========================================
  ;; MATH FUNCTIONS (56 functions)
  ;; =========================================
  ;; Trigonometric
  (import "env" "math_sin" (func (param f64) (result f64)))
  (import "env" "math.sin" (func (param f64) (result f64)))
  (import "env" "math_cos" (func (param f64) (result f64)))
  (import "env" "math.cos" (func (param f64) (result f64)))
  (import "env" "math_tan" (func (param f64) (result f64)))
  (import "env" "math.tan" (func (param f64) (result f64)))
  ;; Inverse Trigonometric
  (import "env" "math_asin" (func (param f64) (result f64)))
  (import "env" "math.asin" (func (param f64) (result f64)))
  (import "env" "math_acos" (func (param f64) (result f64)))
  (import "env" "math.acos" (func (param f64) (result f64)))
  (import "env" "math_atan" (func (param f64) (result f64)))
  (import "env" "math.atan" (func (param f64) (result f64)))
  (import "env" "math_atan2" (func (param f64 f64) (result f64)))
  (import "env" "math.atan2" (func (param f64 f64) (result f64)))
  ;; Hyperbolic
  (import "env" "math_sinh" (func (param f64) (result f64)))
  (import "env" "math.sinh" (func (param f64) (result f64)))
  (import "env" "math_cosh" (func (param f64) (result f64)))
  (import "env" "math.cosh" (func (param f64) (result f64)))
  (import "env" "math_tanh" (func (param f64) (result f64)))
  (import "env" "math.tanh" (func (param f64) (result f64)))
  ;; Logarithmic
  (import "env" "math_ln" (func (param f64) (result f64)))
  (import "env" "math.ln" (func (param f64) (result f64)))
  (import "env" "math_log10" (func (param f64) (result f64)))
  (import "env" "math.log10" (func (param f64) (result f64)))
  (import "env" "math_log2" (func (param f64) (result f64)))
  (import "env" "math.log2" (func (param f64) (result f64)))
  ;; Exponential
  (import "env" "math_exp" (func (param f64) (result f64)))
  (import "env" "math.exp" (func (param f64) (result f64)))
  (import "env" "math_exp2" (func (param f64) (result f64)))
  (import "env" "math.exp2" (func (param f64) (result f64)))
  ;; Power & Root
  (import "env" "math_pow" (func (param f64 f64) (result f64)))
  (import "env" "math.pow" (func (param f64 f64) (result f64)))
  (import "env" "math_sqrt" (func (param f64) (result f64)))
  (import "env" "math.sqrt" (func (param f64) (result f64)))
  ;; Rounding
  (import "env" "math_floor" (func (param f64) (result f64)))
  (import "env" "math.floor" (func (param f64) (result f64)))
  (import "env" "math_ceil" (func (param f64) (result f64)))
  (import "env" "math.ceil" (func (param f64) (result f64)))
  (import "env" "math_round" (func (param f64) (result f64)))
  (import "env" "math.round" (func (param f64) (result f64)))
  (import "env" "math_trunc" (func (param f64) (result f64)))
  (import "env" "math.trunc" (func (param f64) (result f64)))
  ;; Utility
  (import "env" "math_abs" (func (param f64) (result f64)))
  (import "env" "math.abs" (func (param f64) (result f64)))
  (import "env" "math_min" (func (param f64 f64) (result f64)))
  (import "env" "math.min" (func (param f64 f64) (result f64)))
  (import "env" "math_max" (func (param f64 f64) (result f64)))
  (import "env" "math.max" (func (param f64 f64) (result f64)))
  (import "env" "math_sign" (func (param f64) (result f64)))
  (import "env" "math.sign" (func (param f64) (result f64)))
  ;; Constants & Random
  (import "env" "math_pi" (func (result f64)))
  (import "env" "math.pi" (func (result f64)))
  (import "env" "math_e" (func (result f64)))
  (import "env" "math.e" (func (result f64)))
  (import "env" "math_random" (func (result f64)))
  (import "env" "math.random" (func (result f64)))

  ;; =========================================
  ;; STRING OPERATIONS (34 functions)
  ;; =========================================
  ;; Concatenation
  (import "env" "string_concat" (func (param i32 i32) (result i32)))
  (import "env" "string.concat" (func (param i32 i32) (result i32)))
  ;; Manipulation
  (import "env" "string_substring" (func (param i32 i32 i32) (result i32)))
  (import "env" "string.substring" (func (param i32 i32 i32) (result i32)))
  (import "env" "string_trim" (func (param i32) (result i32)))
  (import "env" "string.trim" (func (param i32) (result i32)))
  (import "env" "string_trim_start" (func (param i32) (result i32)))
  (import "env" "string.trimStart" (func (param i32) (result i32)))
  (import "env" "string_trim_end" (func (param i32) (result i32)))
  (import "env" "string.trimEnd" (func (param i32) (result i32)))
  (import "env" "string_to_upper" (func (param i32) (result i32)))
  (import "env" "string.toUpperCase" (func (param i32) (result i32)))
  (import "env" "string_toUpperCase" (func (param i32) (result i32)))
  (import "env" "string_to_lower" (func (param i32) (result i32)))
  (import "env" "string.toLowerCase" (func (param i32) (result i32)))
  (import "env" "string_toLowerCase" (func (param i32) (result i32)))
  (import "env" "string_replace" (func (param i32 i32 i32) (result i32)))
  (import "env" "string.replace" (func (param i32 i32 i32) (result i32)))
  (import "env" "string_split" (func (param i32 i32) (result i32)))
  (import "env" "string.split" (func (param i32 i32) (result i32)))
  (import "env" "string_index_of" (func (param i32 i32) (result i32)))
  (import "env" "string_compare" (func (param i32 i32) (result i32)))
  ;; Type conversions (to string)
  (import "env" "int_to_string" (func (param i32) (result i32)))
  (import "env" "integer.toString" (func (param i32) (result i32)))
  (import "env" "float_to_string" (func (param f64) (result i32)))
  (import "env" "number.toString" (func (param f64) (result i32)))
  (import "env" "bool_to_string" (func (param i32) (result i32)))
  (import "env" "boolean.toString" (func (param i32) (result i32)))
  ;; Type conversions (from string)
  (import "env" "string_to_int" (func (param i32) (result i32)))
  (import "env" "string.toInteger" (func (param i32) (result i32)))
  (import "env" "string_to_float" (func (param i32) (result f64)))
  (import "env" "string.toNumber" (func (param i32) (result f64)))
  (import "env" "string_to_bool" (func (param i32) (result i32)))
  (import "env" "string.toBoolean" (func (param i32) (result i32)))

  ;; =========================================
  ;; DATABASE (5 functions)
  ;; =========================================
  (import "env" "_db_query" (func (param i32 i32 i32 i32) (result i32)))
  (import "env" "_db_execute" (func (param i32 i32 i32 i32) (result i64)))
  (import "env" "_db_begin" (func (result i32)))
  (import "env" "_db_commit" (func (result i32)))
  (import "env" "_db_rollback" (func (result i32)))

  ;; =========================================
  ;; FILE I/O (5 functions)
  ;; =========================================
  (import "env" "file_read" (func (param i32 i32 i32) (result i32)))
  (import "env" "file_write" (func (param i32 i32 i32 i32) (result i32)))
  (import "env" "file_exists" (func (param i32 i32) (result i32)))
  (import "env" "file_delete" (func (param i32 i32) (result i32)))
  (import "env" "file_append" (func (param i32 i32 i32 i32) (result i32)))

  ;; =========================================
  ;; HTTP CLIENT (22 functions)
  ;; =========================================
  (import "env" "http_get" (func (param i32 i32) (result i32)))
  (import "env" "http_post" (func (param i32 i32 i32 i32) (result i32)))
  (import "env" "http_put" (func (param i32 i32 i32 i32) (result i32)))
  (import "env" "http_patch" (func (param i32 i32 i32 i32) (result i32)))
  (import "env" "http_delete" (func (param i32 i32) (result i32)))
  (import "env" "http_head" (func (param i32 i32) (result i32)))
  (import "env" "http_options" (func (param i32 i32) (result i32)))
  (import "env" "http_post_json" (func (param i32 i32 i32 i32) (result i32)))
  (import "env" "http_put_json" (func (param i32 i32 i32 i32) (result i32)))
  (import "env" "http_patch_json" (func (param i32 i32 i32 i32) (result i32)))
  (import "env" "http_post_form" (func (param i32 i32 i32 i32) (result i32)))
  (import "env" "http_get_with_headers" (func (param i32 i32 i32 i32) (result i32)))
  (import "env" "http_post_with_headers" (func (param i32 i32 i32 i32 i32 i32) (result i32)))
  (import "env" "http_set_user_agent" (func (param i32 i32)))
  (import "env" "http_set_timeout" (func (param i64)))
  (import "env" "http_set_max_redirects" (func (param i64)))
  (import "env" "http_enable_cookies" (func (param i32)))
  (import "env" "http_get_response_code" (func (result i64)))
  (import "env" "http_get_response_headers" (func (result i32)))
  (import "env" "http_encode_url" (func (param i32 i32) (result i32)))
  (import "env" "http_decode_url" (func (param i32 i32) (result i32)))
  (import "env" "http_build_query" (func (param i32 i32) (result i32)))

  ;; =========================================
  ;; CRYPTO (7 functions)
  ;; =========================================
  (import "env" "_crypto_hash_password" (func (param i32 i32) (result i32)))
  (import "env" "_crypto_verify_password" (func (param i32 i32 i32 i32) (result i32)))
  (import "env" "_crypto_random_bytes" (func (param i64) (result i32)))
  (import "env" "_crypto_random_hex" (func (param i64) (result i32)))
  (import "env" "_crypto_hash_sha256" (func (param i32 i32) (result i32)))
  (import "env" "_crypto_hash_sha512" (func (param i32 i32) (result i32)))
  (import "env" "_crypto_hmac" (func (param i32 i32 i32 i32 i32 i32) (result i32)))

  ;; =========================================
  ;; JWT (3 functions)
  ;; =========================================
  (import "env" "_jwt_sign" (func (param i32 i32 i32 i32 i32 i32) (result i32)))
  (import "env" "_jwt_verify" (func (param i32 i32 i32 i32 i32 i32) (result i32)))
  (import "env" "_jwt_decode" (func (param i32 i32) (result i32)))

  ;; =========================================
  ;; ENVIRONMENT (1 function)
  ;; =========================================
  (import "env" "_env_get" (func (param i32 i32) (result i32)))

  ;; =========================================
  ;; TIME (1 function)
  ;; =========================================
  (import "env" "_time_now" (func (result i64)))

  ;; =========================================
  ;; LIST FUNCTIONS (1 function)
  ;; =========================================
  (import "env" "list.push_f64" (func (param i32 f64) (result i32)))

  ;; =========================================
  ;; MEMORY RUNTIME (5 functions)
  ;; =========================================
  (import "memory_runtime" "mem_alloc" (func (param i32 i32) (result i32)))
  (import "memory_runtime" "mem_retain" (func (param i32)))
  (import "memory_runtime" "mem_release" (func (param i32)))
  (import "memory_runtime" "mem_scope_push" (func))
  (import "memory_runtime" "mem_scope_pop" (func))

  ;; =========================================
  ;; REQUIRED EXPORTS (for host functions that use malloc)
  ;; =========================================
  (memory (export "memory") 1)
  (global (export "__heap_ptr") (mut i32) (i32.const 1024))

  ;; Minimal malloc stub - returns ptr and advances heap
  (func (export "malloc") (param $size i32) (result i32)
    (local $ptr i32)
    (local.set $ptr (global.get 0))
    (global.set 0 (i32.add (local.get $ptr) (local.get $size)))
    (local.get $ptr)
  )
)
