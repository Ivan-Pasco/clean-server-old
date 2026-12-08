//! Internationalization (i18n) runtime for frame.locale.
//!
//! Provides:
//! - `LocaleState` — translation maps and default locale, shared across all requests for a module.
//! - The active locale of a request lives in its own `WasmState` (`active_locale`), so
//!   concurrent requests cannot interfere with each other.
//! - Translation lookup with locale fallback and `{placeholder}` interpolation.
//! - CLDR-simplified plural form selection (`_zero`, `_one`, `_few`, `_many`, `_other`).
//! - Locale-aware number, currency, and date formatting backed by `chrono` for date/time
//!   and a hand-rolled decimal formatter for number/currency (covers the 9 most-used locales).

use chrono::{DateTime, Datelike, TimeZone, Utc, Weekday};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

// ---------------------------------------------------------------------------
// RTL detection
// ---------------------------------------------------------------------------

/// Primary language tags whose script is right-to-left.
const RTL_LANGUAGES: &[&str] = &[
    "ar", "he", "fa", "ur", "yi", "dv", "ha", "khw", "ks", "ku", "ps", "sd", "ug",
];

/// Return `true` when the primary language subtag of `locale` is RTL.
pub fn is_rtl(locale: &str) -> bool {
    let primary = locale.split('-').next().unwrap_or(locale).to_lowercase();
    RTL_LANGUAGES.iter().any(|&rtl| rtl == primary)
}

// ---------------------------------------------------------------------------
// Locale detection
// ---------------------------------------------------------------------------

/// How a request's locale is chosen (frame.locale `locale: detection`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Detection {
    /// The fixed chain: `?locale=` query parameter, then the `cl_locale`
    /// cookie, then `Accept-Language` (preference order), then the default.
    /// Every source is checked against the loaded locales; a value with no
    /// loaded catalog is skipped.
    Auto,
    /// No detection: only `locale.set()` changes the locale.
    Manual,
}

impl Detection {
    /// Parse a `detection` value: `auto` or `manual`.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "auto" => Some(Self::Auto),
            "manual" => Some(Self::Manual),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Translation store
// ---------------------------------------------------------------------------

/// Holds all loaded translation maps for a module.
#[derive(Debug, Default)]
pub struct LocaleState {
    /// The module's default locale (frame.locale `locale: default`).
    pub default_locale: String,
    /// The locale consulted when a key is missing from the requested and the
    /// default locale (frame.locale `locale: fallback`).
    pub fallback_locale: String,
    pub translations: HashMap<String, HashMap<String, String>>,
    /// Locales in the order their translations were first loaded.
    load_order: Vec<String>,
    /// The detection set by `_i18n_configure`. `None` (a module that never
    /// configured one) behaves as `Detection::Auto`.
    pub detection: Option<Detection>,
    /// `_i18n_configure` named the fallback locale explicitly.
    fallback_configured: bool,
}

impl LocaleState {
    pub fn new(default_locale: impl Into<String>) -> Self {
        let default_locale = default_locale.into();
        Self {
            fallback_locale: default_locale.clone(),
            default_locale,
            translations: HashMap::new(),
            load_order: Vec::new(),
            detection: None,
            fallback_configured: false,
        }
    }

    /// Apply a `locale:` block (`_i18n_configure`): the default and fallback
    /// locales (an empty fallback means the default) and the detection
    /// strategy.
    pub fn configure(&mut self, default_locale: &str, fallback_locale: &str, detection: Detection) {
        self.default_locale = default_locale.to_string();
        self.fallback_locale = if fallback_locale.is_empty() {
            default_locale.to_string()
        } else {
            fallback_locale.to_string()
        };
        self.fallback_configured = true;
        self.detection = Some(detection);
    }

    /// Load every translation file `<tag>.json` in `dir`, in file-name order;
    /// the file stem is the locale tag. Returns the loaded tags, or the
    /// errors (unreadable folder, unreadable or invalid file) — a bad file
    /// does not stop the others from loading.
    pub fn load_dir(&mut self, dir: &std::path::Path) -> Result<Vec<String>, Vec<String>> {
        let entries = std::fs::read_dir(dir).map_err(|e| {
            vec![format!(
                "{}: cannot read the translations folder: {}",
                dir.display(),
                e
            )]
        })?;
        let mut files: Vec<std::path::PathBuf> = entries
            .filter_map(|entry| entry.ok().map(|e| e.path()))
            .filter(|path| {
                path.is_file() && path.extension().and_then(|x| x.to_str()) == Some("json")
            })
            .collect();
        files.sort();
        let mut loaded = Vec::new();
        let mut errors = Vec::new();
        for path in files {
            let Some(tag) = path
                .file_stem()
                .and_then(|s| s.to_str())
                .map(str::to_string)
            else {
                continue;
            };
            match std::fs::read_to_string(&path) {
                Ok(json) => match self.load_json(&tag, &json) {
                    Ok(()) => loaded.push(tag),
                    Err(e) => errors.push(format!("{}: {}", path.display(), e)),
                },
                Err(e) => errors.push(format!("{}: cannot read the file: {}", path.display(), e)),
            }
        }
        if errors.is_empty() {
            Ok(loaded)
        } else {
            Err(errors)
        }
    }

    /// Set the module's default locale (startup `_i18n_set_locale`).
    ///
    /// frame.locale's startup code loads the default locale's translations,
    /// then the fallback locale's (only when it differs), then selects the
    /// default. The fallback is therefore the first loaded locale other than
    /// the default; with none, the default is its own fallback.
    /// With a fallback set by `_i18n_configure`, only the default changes.
    pub fn set_default_locale(&mut self, locale: &str) {
        self.default_locale = locale.to_string();
        if self.fallback_configured {
            return;
        }
        self.fallback_locale = self
            .load_order
            .iter()
            .find(|l| l.as_str() != locale)
            .cloned()
            .unwrap_or_else(|| locale.to_string());
    }

    /// Load (or replace) the translation map for `locale` from a catalog.
    ///
    /// A catalog is a JSON object with `"schema_version": 1` (an integer);
    /// every other leaf is a string, and nested objects form dot-separated
    /// key paths. On an invalid catalog nothing is loaded and the error
    /// names the problem (the caller prefixes the file).
    pub fn load_json(&mut self, locale: &str, json_str: &str) -> Result<(), String> {
        let flat = parse_catalog(json_str)?;
        self.translations.insert(locale.to_string(), flat);
        if !self.load_order.iter().any(|l| l == locale) {
            self.load_order.push(locale.to_string());
        }
        Ok(())
    }

    /// The loaded locale a requested tag selects: the tag itself, else its
    /// primary language (`fr-CA` selects `fr`). `None` when no catalog is
    /// loaded for either.
    pub fn resolve_loaded(&self, tag: &str) -> Option<String> {
        if tag.is_empty() {
            return None;
        }
        if self.translations.contains_key(tag) {
            return Some(tag.to_string());
        }
        let primary = tag.split('-').next().unwrap_or(tag);
        self.translations
            .contains_key(primary)
            .then(|| primary.to_string())
    }

    fn lookup_raw(&self, key: &str, locale: &str) -> Option<&str> {
        if let Some(map) = self.translations.get(locale)
            && let Some(val) = map.get(key)
        {
            return Some(val.as_str());
        }
        if let Some(dash) = locale.find('-') {
            let primary = &locale[..dash];
            if primary != locale
                && let Some(map) = self.translations.get(primary)
                && let Some(val) = map.get(key)
            {
                return Some(val.as_str());
            }
        }
        for candidate in [&self.default_locale, &self.fallback_locale] {
            if locale != candidate.as_str()
                && let Some(map) = self.translations.get(candidate)
                && let Some(val) = map.get(key)
            {
                return Some(val.as_str());
            }
        }
        None
    }

    pub fn translate(&self, key: &str, locale: &str, params_json: &str) -> String {
        let template = match self.lookup_raw(key, locale) {
            Some(t) => t.to_owned(),
            None => return key.to_owned(),
        };
        interpolate(&template, params_json)
    }

    /// Serialize all loaded translation bundles as a compact JSON object suitable
    /// for SSR injection as `window.__CLEAN_I18N__`.
    ///
    /// The shape is `{ "en": { "key": "value", ... }, "fr": { ... } }`,
    /// matching the flat-key lookup pattern expected by the browser-side loader.
    ///
    /// Returns `None` when no translations have been loaded yet (fresh state or
    /// all-empty maps), so callers can skip injection rather than emit an empty object.
    ///
    /// The returned string is HTML-safe: `</` is escaped to `<\/` and the
    /// Unicode line separator (U+2028) and paragraph separator (U+2029) are
    /// replaced with their `\uXXXX` JSON escape sequences so the payload is
    /// safe to embed directly inside a `<script>` element.
    pub fn bundle_as_json(&self) -> Option<String> {
        if self.translations.is_empty() {
            return None;
        }

        // Build a deterministic JSON value from the flat translation maps.
        // Using serde_json::Map preserves insertion order; sort keys for
        // reproducibility and easier inspection in DevTools.
        let mut outer = serde_json::Map::new();
        let mut locales: Vec<&String> = self.translations.keys().collect();
        locales.sort_unstable();

        for locale in locales {
            let flat = &self.translations[locale];
            let mut inner = serde_json::Map::new();
            let mut keys: Vec<&String> = flat.keys().collect();
            keys.sort_unstable();
            for k in keys {
                inner.insert(k.clone(), serde_json::Value::String(flat[k].clone()));
            }
            outer.insert(locale.clone(), serde_json::Value::Object(inner));
        }

        let raw = serde_json::to_string(&serde_json::Value::Object(outer))
            .expect("serde_json::to_string of a Value::Object cannot fail");

        // HTML-safety escaping for embedding inside a <script> element:
        //   1. `</`  → `<\/`  prevents a `</script>` from closing the tag early
        //   2. U+2028 (line separator) and U+2029 (paragraph separator) are
        //      technically valid in JSON strings but break JS parsers when
        //      embedded in a <script> block because they are treated as
        //      line-terminators in ECMAScript.
        Some(html_safe_json(&raw))
    }

    /// The fallback locale tag as an HTML-safe JSON string literal, for SSR
    /// injection as `window.__CLEAN_I18N_FALLBACK__` (the browser runtime
    /// uses that catalog when a key is missing from the active one).
    pub fn fallback_as_json(&self) -> String {
        let raw = serde_json::to_string(&self.fallback_locale)
            .expect("serde_json::to_string of a string cannot fail");
        html_safe_json(&raw)
    }

    /// The locale whose catalog holds the plural forms used by `tc`: the
    /// active locale (exact tag, then its primary language), then the default
    /// and fallback locales — the first one that has any plural form of `key`.
    fn plural_source_locale<'a>(&'a self, key: &str, locale: &'a str) -> Option<&'a str> {
        let has_form = |loc: &str| {
            self.translations.get(loc).is_some_and(|map| {
                PLURAL_SUFFIXES
                    .iter()
                    .any(|suffix| map.contains_key(&format!("{}_{}", key, suffix)))
            })
        };
        let primary = locale.split('-').next().unwrap_or(locale);
        [
            locale,
            primary,
            self.default_locale.as_str(),
            self.fallback_locale.as_str(),
        ]
        .into_iter()
        .find(|loc| has_form(loc))
    }

    pub fn translate_count(
        &self,
        key: &str,
        count: i64,
        locale: &str,
        params_json: &str,
    ) -> String {
        let merged = inject_count(params_json, count);

        // Decision LOC-08: the plural forms of a key come from ONE locale.
        // The fallback locale is used only when the active locale has no form
        // of the key at all, so a result never mixes languages.
        let Some(source) = self.plural_source_locale(key, locale) else {
            return key.to_owned();
        };
        let Some(map) = self.translations.get(source) else {
            return key.to_owned();
        };

        // `_zero` is an optional override for count 0 in any language.
        if count == 0
            && let Some(t) = map.get(&format!("{}_zero", key))
        {
            return interpolate(t, &merged);
        }
        let category = plural_category(count, source, key, self);
        if let Some(t) = map.get(&format!("{}_{}", key, category)) {
            return interpolate(t, &merged);
        }
        if let Some(t) = map.get(&format!("{}_other", key)) {
            return interpolate(t, &merged);
        }
        key.to_owned()
    }
}

/// Make serialized JSON safe to embed inside a `<script>` element: `</`
/// becomes `<\/` and U+2028 / U+2029 become their `\uXXXX` escapes.
fn html_safe_json(raw: &str) -> String {
    raw.replace("</", r"<\/")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

const PLURAL_SUFFIXES: [&str; 6] = ["zero", "one", "two", "few", "many", "other"];

pub type SharedLocaleState = Arc<RwLock<LocaleState>>;

pub fn create_shared_locale_state() -> SharedLocaleState {
    Arc::new(RwLock::new(LocaleState::new("en")))
}

// ---------------------------------------------------------------------------
// JSON flattening
// ---------------------------------------------------------------------------

/// The catalog format version this host reads.
pub const CATALOG_SCHEMA_VERSION: u64 = 1;

/// Parse and validate a catalog (LOC-04/05/06) into flat dot-path keys.
fn parse_catalog(json_str: &str) -> Result<HashMap<String, String>, String> {
    let value: serde_json::Value =
        serde_json::from_str(json_str).map_err(|e| format!("invalid JSON: {}", e))?;
    let serde_json::Value::Object(map) = value else {
        return Err("a catalog must be a JSON object".to_string());
    };
    match map.get("schema_version") {
        None => return Err("`schema_version` is missing (expected 1)".to_string()),
        Some(serde_json::Value::Number(n)) if n.is_i64() || n.is_u64() => match n.as_u64() {
            Some(CATALOG_SCHEMA_VERSION) => {}
            Some(v) => {
                return Err(format!(
                    "`schema_version` {} is higher than the supported version {}",
                    v, CATALOG_SCHEMA_VERSION
                ));
            }
            None => {
                return Err(format!("`schema_version` {} is not valid (expected 1)", n));
            }
        },
        Some(other) => {
            return Err(format!(
                "`schema_version` must be the integer 1, found {}",
                json_kind(other)
            ));
        }
    }
    let mut out = HashMap::new();
    for (k, v) in &map {
        if k == "schema_version" {
            continue;
        }
        flatten_json(v, k.clone(), &mut out)?;
    }
    Ok(out)
}

fn json_kind(value: &serde_json::Value) -> &'static str {
    match value {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "a boolean",
        serde_json::Value::Number(_) => "a number",
        serde_json::Value::String(_) => "a string",
        serde_json::Value::Array(_) => "a list",
        serde_json::Value::Object(_) => "an object",
    }
}

fn flatten_json(
    value: &serde_json::Value,
    prefix: String,
    out: &mut HashMap<String, String>,
) -> Result<(), String> {
    match value {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                flatten_json(v, format!("{}.{}", prefix, k), out)?;
            }
            Ok(())
        }
        serde_json::Value::String(s) => {
            out.insert(prefix, s.clone());
            Ok(())
        }
        other => Err(format!(
            "`{}` must be a string, found {}",
            prefix,
            json_kind(other)
        )),
    }
}

// ---------------------------------------------------------------------------
// Interpolation helpers
// ---------------------------------------------------------------------------

fn interpolate(template: &str, params_json: &str) -> String {
    if !template.contains('{') {
        return template.to_owned();
    }
    let params: serde_json::Value = match serde_json::from_str(params_json) {
        Ok(v) => v,
        Err(_) => return template.to_owned(),
    };
    let obj = match params.as_object() {
        Some(o) => o,
        None => return template.to_owned(),
    };
    let mut result = template.to_owned();
    for (k, v) in obj {
        let placeholder = format!("{{{}}}", k);
        let replacement = match v {
            serde_json::Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        result = result.replace(&placeholder, &replacement);
    }
    result
}

fn inject_count(params_json: &str, count: i64) -> String {
    let mut obj: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(params_json).unwrap_or_default();
    obj.entry("count".to_string())
        .or_insert_with(|| serde_json::Value::Number(count.into()));
    serde_json::to_string(&obj).unwrap_or_else(|_| "{}".to_string())
}

// ---------------------------------------------------------------------------
// CLDR plural rules (simplified)
// ---------------------------------------------------------------------------

pub fn plural_category(count: i64, locale: &str, _key: &str, _state: &LocaleState) -> &'static str {
    let primary = locale.split('-').next().unwrap_or(locale).to_lowercase();
    let abs = count.unsigned_abs();

    match primary.as_str() {
        "ar" => match abs {
            0 => "zero",
            1 => "one",
            2 => "two",
            3..=10 => "few",
            11..=99 => "many",
            _ => {
                let r100 = abs % 100;
                match r100 {
                    3..=10 => "few",
                    11..=99 => "many",
                    _ => "other",
                }
            }
        },
        "he" => match abs {
            0 => "zero",
            1 => "one",
            2 => "two",
            _ if abs.is_multiple_of(10) => "many",
            _ => "other",
        },
        "ru" | "uk" | "be" => slavic_ru(abs),
        "pl" => {
            if abs == 1 {
                "one"
            } else {
                let r10 = abs % 10;
                let r100 = abs % 100;
                if (2..=4).contains(&r10) && !(12..=14).contains(&r100) {
                    "few"
                } else if r10 == 0 || r10 >= 5 || (10..=20).contains(&r100) {
                    "many"
                } else {
                    "other"
                }
            }
        }
        "cs" | "sk" => match abs {
            1 => "one",
            2..=4 => "few",
            _ => "other",
        },
        "sl" => {
            let r100 = abs % 100;
            match r100 {
                1 => "one",
                2 => "two",
                3..=4 => "few",
                _ => "other",
            }
        }
        "fr" | "pt" => {
            if abs <= 1 {
                "one"
            } else {
                "other"
            }
        }
        "ja" | "zh" | "ko" | "th" | "vi" | "id" | "ms" => "other",
        _ => {
            if abs == 1 {
                "one"
            } else {
                "other"
            }
        }
    }
}

fn slavic_ru(abs: u64) -> &'static str {
    let r10 = abs % 10;
    let r100 = abs % 100;
    if r10 == 1 && r100 != 11 {
        "one"
    } else if (2..=4).contains(&r10) && !(12..=14).contains(&r100) {
        "few"
    } else {
        "many"
    }
}

// ---------------------------------------------------------------------------
// Number formatting
// ---------------------------------------------------------------------------

struct LocaleNumberFormat {
    group: char,
    decimal: char,
}

fn number_format_for(locale: &str) -> LocaleNumberFormat {
    let primary = locale.split('-').next().unwrap_or(locale).to_lowercase();
    match primary.as_str() {
        "de" | "nl" | "it" | "pl" | "cs" | "sk" | "hu" | "hr" | "bg" | "ro" | "tr" | "el"
        | "ru" | "uk" | "be" | "sl" | "sr" | "no" | "fi" | "da" | "sv" | "nb" => {
            LocaleNumberFormat {
                group: '.',
                decimal: ',',
            }
        }
        "fr" => LocaleNumberFormat {
            group: '\u{202F}',
            decimal: ',',
        },
        _ => LocaleNumberFormat {
            group: ',',
            decimal: '.',
        },
    }
}

pub fn format_number(value: f64, locale: &str, decimals: i32, use_grouping: bool) -> String {
    if value.is_nan() {
        return "NaN".to_string();
    }
    if value.is_infinite() {
        return if value > 0.0 {
            "\u{221E}".to_string()
        } else {
            "-\u{221E}".to_string()
        };
    }
    let fmt = number_format_for(locale);
    let d = if decimals < 0 { 2 } else { decimals as usize };
    let negative = value < 0.0;
    let abs_val = value.abs();
    let raw = format!("{:.prec$}", abs_val, prec = d);
    let (int_part, frac_part) = if let Some(dot_pos) = raw.find('.') {
        (&raw[..dot_pos], &raw[dot_pos + 1..])
    } else {
        (raw.as_str(), "")
    };
    let int_formatted = if use_grouping && int_part.len() > 3 {
        let mut out = String::with_capacity(int_part.len() + int_part.len() / 3);
        for (i, ch) in int_part.chars().rev().enumerate() {
            if i > 0 && i % 3 == 0 {
                out.push(fmt.group);
            }
            out.push(ch);
        }
        out.chars().rev().collect()
    } else {
        int_part.to_string()
    };
    let mut result = String::new();
    if negative {
        result.push('-');
    }
    result.push_str(&int_formatted);
    if d > 0 && !frac_part.is_empty() {
        result.push(fmt.decimal);
        result.push_str(frac_part);
    }
    result
}

pub fn parse_number_options(options_json: &str) -> (i32, bool) {
    let obj: serde_json::Value = serde_json::from_str(options_json).unwrap_or_default();
    let decimals = obj
        .get("maximumFractionDigits")
        .or_else(|| obj.get("minimumFractionDigits"))
        .and_then(|v| v.as_i64())
        .map(|v| v.clamp(0, 20) as i32)
        .unwrap_or(-1);
    let use_grouping = obj
        .get("useGrouping")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    (decimals, use_grouping)
}

/// `style` of `locale.formatNumber` options.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NumberStyle {
    Decimal,
    /// The value times 100 with the locale's percent sign (`0.5` → `50%`).
    Percent,
}

/// Checked `locale.formatNumber` options (LOC-14).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NumberOptions {
    pub style: NumberStyle,
    pub min_fraction_digits: usize,
    pub max_fraction_digits: usize,
    pub use_grouping: bool,
}

/// Read `locale.formatNumber` options (JSON object text; `""` = none).
/// Keys: `style` (`"decimal"` / `"percent"`), `minimumFractionDigits` and
/// `maximumFractionDigits` (whole numbers 0–20, minimum ≤ maximum) and
/// `useGrouping` (boolean). Any other key or a bad value is an error.
/// Without fraction digits a decimal has 2 and a percent 0.
pub fn parse_number_options_checked(options_json: &str) -> Result<NumberOptions, String> {
    let text = options_json.trim();
    let obj = if text.is_empty() {
        serde_json::Map::new()
    } else {
        match serde_json::from_str::<serde_json::Value>(text) {
            Ok(serde_json::Value::Object(map)) => map,
            _ => return Err(format!("options must be a JSON object, got `{}`", text)),
        }
    };
    let mut style = NumberStyle::Decimal;
    let mut min = None;
    let mut max = None;
    let mut use_grouping = true;
    for (key, value) in &obj {
        match key.as_str() {
            "style" => {
                style = match value.as_str() {
                    Some("decimal") => NumberStyle::Decimal,
                    Some("percent") => NumberStyle::Percent,
                    _ => {
                        return Err(format!(
                            "style must be \"decimal\" or \"percent\", got {}",
                            value
                        ));
                    }
                };
            }
            "minimumFractionDigits" | "maximumFractionDigits" => {
                let digits =
                    value.as_u64().filter(|d| *d <= 20).ok_or_else(|| {
                        format!("{} must be a whole number 0-20, got {}", key, value)
                    })? as usize;
                if key == "minimumFractionDigits" {
                    min = Some(digits);
                } else {
                    max = Some(digits);
                }
            }
            "useGrouping" => {
                use_grouping = value
                    .as_bool()
                    .ok_or_else(|| format!("useGrouping must be true or false, got {}", value))?;
            }
            other => return Err(format!("unknown option `{}`", other)),
        }
    }
    let default = match style {
        NumberStyle::Decimal => 2,
        NumberStyle::Percent => 0,
    };
    let (min, max) = match (min, max) {
        (Some(min), Some(max)) if min > max => {
            return Err(format!(
                "minimumFractionDigits ({}) is greater than maximumFractionDigits ({})",
                min, max
            ));
        }
        (Some(min), Some(max)) => (min, max),
        (Some(min), None) => (min, min.max(default)),
        (None, Some(max)) => (max.min(default), max),
        (None, None) => (default, default),
    };
    Ok(NumberOptions {
        style,
        min_fraction_digits: min,
        max_fraction_digits: max,
        use_grouping,
    })
}

/// Format `value` with checked options: rounded to the maximum fraction
/// digits, trailing zeros dropped down to the minimum; a percent is the
/// value times 100 with the locale's percent pattern.
pub fn format_number_with(value: f64, locale: &str, options: &NumberOptions) -> String {
    let scaled = match options.style {
        NumberStyle::Decimal => value,
        NumberStyle::Percent => value * 100.0,
    };
    let mut text = format_number(
        scaled,
        locale,
        options.max_fraction_digits as i32,
        options.use_grouping,
    );
    if options.max_fraction_digits > options.min_fraction_digits && scaled.is_finite() {
        let decimal = number_format_for(locale).decimal;
        if let Some(pos) = text.rfind(decimal) {
            let keep = pos + decimal.len_utf8() + options.min_fraction_digits;
            while text.len() > keep && text.ends_with('0') {
                text.pop();
            }
            if text.ends_with(decimal) {
                text.pop();
            }
        }
    }
    match options.style {
        NumberStyle::Decimal => text,
        NumberStyle::Percent => percent_pattern(locale, &text),
    }
}

/// CLDR percent patterns: `50%`, `50 %` (no-break space), `50 %` (narrow
/// no-break space, French) or `%50` (Turkish).
fn percent_pattern(locale: &str, number: &str) -> String {
    let primary = locale.split('-').next().unwrap_or(locale).to_lowercase();
    match primary.as_str() {
        "fr" => format!("{}\u{202F}%", number),
        "de" | "es" | "ru" | "uk" | "be" | "cs" | "sk" | "sv" | "da" | "nb" | "no" | "fi"
        | "bg" | "ro" | "lt" | "lv" | "et" | "sl" | "hr" | "sr" | "el" => {
            format!("{}\u{00A0}%", number)
        }
        "tr" => format!("%{}", number),
        _ => format!("{}%", number),
    }
}

// ---------------------------------------------------------------------------
// Locale tags
// ---------------------------------------------------------------------------

/// ISO 639-1 language codes, plus the three-letter languages CLDR uses
/// without a two-letter code.
const LANGUAGES: &str = "aa ab ae af ak am an ar as av ay az ba be bg bh bi bm bn bo br bs ca \
ce ch co cr cs cu cv cy da de dv dz ee el en eo es et eu fa ff fi fj fo fr fy ga gd gl gn gu gv \
ha he hi ho hr ht hu hy hz ia id ie ig ii ik io is it iu ja jv ka kg ki kj kk kl km kn ko kr ks \
ku kv kw ky la lb lg li ln lo lt lu lv mg mh mi mk ml mn mr ms mt my na nb nd ne ng nl nn no nr \
nv ny oc oj om or os pa pi pl ps pt qu rm rn ro ru rw sa sc sd se sg si sk sl sm sn so sq sr ss \
st su sv sw ta te tg th ti tk tl tn to tr ts tt tw ty ug uk ur uz ve vi vo wa wo xh yi yo za zh \
zu fil haw yue gsw ast ckb";

/// ISO 3166-1 alpha-2 region codes.
const REGIONS: &str = "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI \
BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ \
DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ \
GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN \
KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS \
MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT \
PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF \
TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM \
ZW";

/// The region subtag of a locale tag, upper case (`""` when there is none).
fn locale_region(locale: &str) -> String {
    locale
        .split('-')
        .skip(1)
        .find(|p| p.len() == 2 || (p.len() == 3 && p.bytes().all(|b| b.is_ascii_digit())))
        .map(|p| p.to_ascii_uppercase())
        .unwrap_or_default()
}

/// Check a locale tag: `language[-Script][-REGION]` with a known language
/// (ISO 639), an optional four-letter script and a known region (ISO 3166
/// or a three-digit UN M.49 area). `zz-ZZ` is an error, not English.
pub fn check_locale_tag(tag: &str) -> Result<(), String> {
    let mut parts = tag.split(['-', '_']);
    let language = parts.next().unwrap_or("").to_ascii_lowercase();
    if !LANGUAGES.split_whitespace().any(|l| l == language) {
        return Err(format!("unknown locale `{}`", tag));
    }
    let mut seen_region = false;
    for (i, part) in parts.enumerate() {
        let script = i == 0 && part.len() == 4 && part.bytes().all(|b| b.is_ascii_alphabetic());
        let region = !seen_region
            && ((part.len() == 2
                && REGIONS
                    .split_whitespace()
                    .any(|r| r.eq_ignore_ascii_case(part)))
                || (part.len() == 3 && part.bytes().all(|b| b.is_ascii_digit())));
        if region {
            seen_region = true;
        } else if !script {
            return Err(format!("unknown locale `{}`", tag));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Currency formatting
// ---------------------------------------------------------------------------

/// Active ISO 4217 currency codes.
const CURRENCIES: &str = "AED AFN ALL AMD ANG AOA ARS AUD AWG AZN BAM BBD BDT BGN BHD BIF BMD \
BND BOB BRL BSD BTN BWP BYN BZD CAD CDF CHF CLP CNY COP CRC CUP CVE CZK DJF DKK DOP DZD EGP ERN \
ETB EUR FJD FKP GBP GEL GHS GIP GMD GNF GTQ GYD HKD HNL HTG HUF IDR ILS INR IQD IRR ISK JMD JOD \
JPY KES KGS KHR KMF KPW KRW KWD KYD KZT LAK LBP LKR LRD LSL LYD MAD MDL MGA MKD MMK MNT MOP MRU \
MUR MVR MWK MXN MYR MZN NAD NGN NIO NOK NPR NZD OMR PAB PEN PGK PHP PKR PLN PYG QAR RON RSD RUB \
RWF SAR SBD SCR SDG SEK SGD SHP SLE SLL SOS SRD SSP STN SVC SYP SZL THB TJS TMT TND TOP TRY TTD \
TWD TZS UAH UGX USD UYU UZS VES VND VUV WST XAF XCD XCG XOF XPF YER ZAR ZMW ZWG ZWL";

/// Check a currency code against ISO 4217 (any case).
pub fn check_currency_code(code: &str) -> Result<(), String> {
    if code.len() == 3
        && CURRENCIES
            .split_whitespace()
            .any(|c| c.eq_ignore_ascii_case(code))
    {
        Ok(())
    } else {
        Err(format!("unknown currency code `{}`", code))
    }
}

fn currency_symbol(code: &str, locale: &str) -> String {
    let upper = code.to_uppercase();
    let primary = locale.split('-').next().unwrap_or(locale).to_lowercase();
    match upper.as_str() {
        "USD" => {
            if primary.starts_with("en") {
                "$".to_string()
            } else {
                "US$".to_string()
            }
        }
        "EUR" => "\u{20AC}".to_string(),
        "GBP" => "\u{00A3}".to_string(),
        "JPY" => "\u{00A5}".to_string(),
        "CNY" | "RMB" => "\u{00A5}".to_string(),
        "CAD" => "CA$".to_string(),
        "AUD" => "A$".to_string(),
        "CHF" => "Fr.".to_string(),
        "INR" => "\u{20B9}".to_string(),
        "KRW" => "\u{20A9}".to_string(),
        "BRL" => "R$".to_string(),
        "MXN" => "MX$".to_string(),
        "SEK" | "NOK" => "kr".to_string(),
        "DKK" => "kr.".to_string(),
        "PLN" => "z\u{0142}".to_string(),
        "CZK" => "K\u{010D}".to_string(),
        "HUF" => "Ft".to_string(),
        "RUB" => "\u{20BD}".to_string(),
        "TRY" => "\u{20BA}".to_string(),
        "SAR" => "\u{FDFC}".to_string(),
        "AED" => "\u{062F}.\u{0625}".to_string(),
        "SGD" => "S$".to_string(),
        "HKD" => "HK$".to_string(),
        "NZD" => "NZ$".to_string(),
        "ZAR" => "R".to_string(),
        "THB" => "\u{0E3F}".to_string(),
        "IDR" => "Rp".to_string(),
        "MYR" => "RM".to_string(),
        "PHP" => "\u{20B1}".to_string(),
        "VND" => "\u{20AB}".to_string(),
        "EGP" => "E\u{00A3}".to_string(),
        "UAH" => "\u{20B4}".to_string(),
        "RON" => "lei".to_string(),
        _ => upper,
    }
}

/// Where a locale puts the currency sign (CLDR currency patterns).
enum CurrencyPlacement {
    /// `$1,299.00`
    Before,
    /// `€ 1.299,00` (no-break space)
    BeforeSpaced,
    /// `1.299,00 €` (no-break space before the sign)
    AfterSpaced,
}

fn currency_placement(locale: &str) -> CurrencyPlacement {
    let primary = locale.split('-').next().unwrap_or(locale).to_lowercase();
    let region = locale_region(locale);
    match primary.as_str() {
        "de" if matches!(region.as_str(), "AT" | "CH" | "LI") => CurrencyPlacement::BeforeSpaced,
        "it" if region == "CH" => CurrencyPlacement::BeforeSpaced,
        "nl" => CurrencyPlacement::BeforeSpaced,
        "de" | "fr" | "it" | "pl" | "cs" | "sk" | "hu" | "ro" | "sv" | "nb" | "no" | "da"
        | "fi" | "ru" | "uk" | "be" | "bg" | "hr" | "sl" | "sr" | "el" => {
            CurrencyPlacement::AfterSpaced
        }
        _ => CurrencyPlacement::Before,
    }
}

pub fn format_currency(value: f64, currency_code: &str, locale: &str) -> String {
    let upper = currency_code.to_uppercase();
    let symbol = currency_symbol(&upper, locale);
    let decimals: i32 = match upper.as_str() {
        "JPY" | "KRW" | "VND" | "IDR" | "HUF" | "CLP" | "ISK" | "PYG" | "UGX" | "RWF" | "BIF"
        | "DJF" | "GNF" | "KMF" | "VUV" | "XAF" | "XOF" | "XPF" => 0,
        "BHD" | "IQD" | "JOD" | "KWD" | "LYD" | "OMR" | "TND" => 3,
        _ => 2,
    };
    let number_str = format_number(value, locale, decimals, true);
    match currency_placement(locale) {
        CurrencyPlacement::Before => format!("{}{}", symbol, number_str),
        CurrencyPlacement::BeforeSpaced => format!("{}\u{00A0}{}", symbol, number_str),
        CurrencyPlacement::AfterSpaced => format!("{}\u{00A0}{}", number_str, symbol),
    }
}

/// `locale.formatCurrency` with its checks (LOC-15): an unknown currency
/// code or locale is an error.
pub fn format_currency_checked(
    value: f64,
    currency_code: &str,
    locale: &str,
) -> Result<String, String> {
    check_currency_code(currency_code)?;
    check_locale_tag(locale)?;
    Ok(format_currency(value, currency_code, locale))
}

/// `locale.formatNumber` with its checks (LOC-14): an unknown locale or a
/// bad option is an error.
pub fn format_number_checked(
    value: f64,
    locale: &str,
    options_json: &str,
) -> Result<String, String> {
    check_locale_tag(locale)?;
    let options = parse_number_options_checked(options_json)?;
    Ok(format_number_with(value, locale, &options))
}

// ---------------------------------------------------------------------------
// Date formatting
// ---------------------------------------------------------------------------

/// Format a Unix timestamp in milliseconds (UTC, `integer`) as a
/// locale-aware date. A style that is not `short`/`medium`/`long`/`full`
/// is a strftime pattern; use `format_date_checked` to reject it.
pub fn format_date(timestamp_ms: i64, style: &str, locale: &str) -> String {
    let dt: DateTime<Utc> = match Utc.timestamp_millis_opt(timestamp_ms).single() {
        Some(dt) => dt,
        None => return "Invalid Date".to_string(),
    };
    let primary = locale.split('-').next().unwrap_or(locale).to_lowercase();
    let region = locale.split('-').nth(1).unwrap_or("").to_uppercase();
    match style {
        "short" => format_date_short(&dt, &primary, &region),
        "medium" => format_date_medium(&dt, &primary),
        "long" => format_date_long(&dt, &primary),
        "full" => format_date_full(&dt, &primary),
        pattern => dt.format(pattern).to_string(),
    }
}

/// `locale.formatDate` with its checks (LOC-17): an unknown style or an
/// unknown (or empty) locale tag is an error.
pub fn format_date_checked(timestamp_ms: i64, style: &str, locale: &str) -> Result<String, String> {
    if !matches!(style, "short" | "medium" | "long" | "full") {
        return Err(format!(
            "unknown date style `{}` (expected short, medium, long or full)",
            style
        ));
    }
    check_locale_tag(locale)?;
    Ok(format_date(timestamp_ms, style, locale))
}

fn format_date_short(dt: &DateTime<Utc>, primary: &str, _region: &str) -> String {
    let y = dt.year() % 100;
    let m = dt.month();
    let d = dt.day();
    match primary {
        "en" => format!("{}/{}/{:02}", m, d, y),
        "de" | "nl" | "pl" | "cs" | "sk" | "hu" | "hr" | "sl" | "sr" | "bg" | "ru" | "uk"
        | "be" | "ro" | "tr" | "el" => format!("{:02}.{:02}.{:02}", d, m, y),
        "fr" | "pt" | "es" | "it" | "nb" | "da" | "sv" | "fi" | "et" | "lv" | "lt" => {
            format!("{:02}/{:02}/{:02}", d, m, y)
        }
        "ja" | "zh" | "ko" => format!("{:02}/{:02}/{:02}", y, m, d),
        _ => format!("{}/{}/{:02}", m, d, y),
    }
}

fn month_abbr(month: u32, primary: &str) -> &'static str {
    match primary {
        "fr" => match month {
            1 => "janv.",
            2 => "f\u{00E9}vr.",
            3 => "mars",
            4 => "avr.",
            5 => "mai",
            6 => "juin",
            7 => "juil.",
            8 => "ao\u{00FB}t",
            9 => "sept.",
            10 => "oct.",
            11 => "nov.",
            12 => "d\u{00E9}c.",
            _ => "???",
        },
        "de" => match month {
            1 => "Jan.",
            2 => "Feb.",
            3 => "M\u{00E4}r.",
            4 => "Apr.",
            5 => "Mai",
            6 => "Juni",
            7 => "Juli",
            8 => "Aug.",
            9 => "Sep.",
            10 => "Okt.",
            11 => "Nov.",
            12 => "Dez.",
            _ => "???",
        },
        "es" => match month {
            1 => "ene.",
            2 => "feb.",
            3 => "mar.",
            4 => "abr.",
            5 => "may.",
            6 => "jun.",
            7 => "jul.",
            8 => "ago.",
            9 => "sep.",
            10 => "oct.",
            11 => "nov.",
            12 => "dic.",
            _ => "???",
        },
        "pt" => match month {
            1 => "jan.",
            2 => "fev.",
            3 => "mar.",
            4 => "abr.",
            5 => "mai.",
            6 => "jun.",
            7 => "jul.",
            8 => "ago.",
            9 => "set.",
            10 => "out.",
            11 => "nov.",
            12 => "dez.",
            _ => "???",
        },
        "ja" => match month {
            1 => "1\u{6708}",
            2 => "2\u{6708}",
            3 => "3\u{6708}",
            4 => "4\u{6708}",
            5 => "5\u{6708}",
            6 => "6\u{6708}",
            7 => "7\u{6708}",
            8 => "8\u{6708}",
            9 => "9\u{6708}",
            10 => "10\u{6708}",
            11 => "11\u{6708}",
            12 => "12\u{6708}",
            _ => "???",
        },
        "zh" => match month {
            1 => "1\u{6708}",
            2 => "2\u{6708}",
            3 => "3\u{6708}",
            4 => "4\u{6708}",
            5 => "5\u{6708}",
            6 => "6\u{6708}",
            7 => "7\u{6708}",
            8 => "8\u{6708}",
            9 => "9\u{6708}",
            10 => "10\u{6708}",
            11 => "11\u{6708}",
            12 => "12\u{6708}",
            _ => "???",
        },
        "ko" => match month {
            1 => "1\u{C6D4}",
            2 => "2\u{C6D4}",
            3 => "3\u{C6D4}",
            4 => "4\u{C6D4}",
            5 => "5\u{C6D4}",
            6 => "6\u{C6D4}",
            7 => "7\u{C6D4}",
            8 => "8\u{C6D4}",
            9 => "9\u{C6D4}",
            10 => "10\u{C6D4}",
            11 => "11\u{C6D4}",
            12 => "12\u{C6D4}",
            _ => "???",
        },
        _ => match month {
            1 => "Jan",
            2 => "Feb",
            3 => "Mar",
            4 => "Apr",
            5 => "May",
            6 => "Jun",
            7 => "Jul",
            8 => "Aug",
            9 => "Sep",
            10 => "Oct",
            11 => "Nov",
            12 => "Dec",
            _ => "???",
        },
    }
}

fn month_full(month: u32, primary: &str) -> &'static str {
    match primary {
        "fr" => match month {
            1 => "janvier",
            2 => "f\u{00E9}vrier",
            3 => "mars",
            4 => "avril",
            5 => "mai",
            6 => "juin",
            7 => "juillet",
            8 => "ao\u{00FB}t",
            9 => "septembre",
            10 => "octobre",
            11 => "novembre",
            12 => "d\u{00E9}cembre",
            _ => "???",
        },
        "de" => match month {
            1 => "Januar",
            2 => "Februar",
            3 => "M\u{00E4}rz",
            4 => "April",
            5 => "Mai",
            6 => "Juni",
            7 => "Juli",
            8 => "August",
            9 => "September",
            10 => "Oktober",
            11 => "November",
            12 => "Dezember",
            _ => "???",
        },
        "es" => match month {
            1 => "enero",
            2 => "febrero",
            3 => "marzo",
            4 => "abril",
            5 => "mayo",
            6 => "junio",
            7 => "julio",
            8 => "agosto",
            9 => "septiembre",
            10 => "octubre",
            11 => "noviembre",
            12 => "diciembre",
            _ => "???",
        },
        "pt" => match month {
            1 => "janeiro",
            2 => "fevereiro",
            3 => "mar\u{00E7}o",
            4 => "abril",
            5 => "maio",
            6 => "junho",
            7 => "julho",
            8 => "agosto",
            9 => "setembro",
            10 => "outubro",
            11 => "novembro",
            12 => "dezembro",
            _ => "???",
        },
        "ja" => month_abbr(month, "ja"),
        "zh" => month_abbr(month, "zh"),
        "ko" => month_abbr(month, "ko"),
        _ => match month {
            1 => "January",
            2 => "February",
            3 => "March",
            4 => "April",
            5 => "May",
            6 => "June",
            7 => "July",
            8 => "August",
            9 => "September",
            10 => "October",
            11 => "November",
            12 => "December",
            _ => "???",
        },
    }
}

fn weekday_full(weekday: Weekday, primary: &str) -> &'static str {
    match primary {
        "fr" => match weekday {
            Weekday::Mon => "lundi",
            Weekday::Tue => "mardi",
            Weekday::Wed => "mercredi",
            Weekday::Thu => "jeudi",
            Weekday::Fri => "vendredi",
            Weekday::Sat => "samedi",
            Weekday::Sun => "dimanche",
        },
        "de" => match weekday {
            Weekday::Mon => "Montag",
            Weekday::Tue => "Dienstag",
            Weekday::Wed => "Mittwoch",
            Weekday::Thu => "Donnerstag",
            Weekday::Fri => "Freitag",
            Weekday::Sat => "Samstag",
            Weekday::Sun => "Sonntag",
        },
        "es" => match weekday {
            Weekday::Mon => "lunes",
            Weekday::Tue => "martes",
            Weekday::Wed => "mi\u{00E9}rcoles",
            Weekday::Thu => "jueves",
            Weekday::Fri => "viernes",
            Weekday::Sat => "s\u{00E1}bado",
            Weekday::Sun => "domingo",
        },
        "pt" => match weekday {
            Weekday::Mon => "segunda-feira",
            Weekday::Tue => "ter\u{00E7}a-feira",
            Weekday::Wed => "quarta-feira",
            Weekday::Thu => "quinta-feira",
            Weekday::Fri => "sexta-feira",
            Weekday::Sat => "s\u{00E1}bado",
            Weekday::Sun => "domingo",
        },
        "ja" => match weekday {
            Weekday::Mon => "\u{6708}\u{66DC}\u{65E5}",
            Weekday::Tue => "\u{706B}\u{66DC}\u{65E5}",
            Weekday::Wed => "\u{6C34}\u{66DC}\u{65E5}",
            Weekday::Thu => "\u{6728}\u{66DC}\u{65E5}",
            Weekday::Fri => "\u{91D1}\u{66DC}\u{65E5}",
            Weekday::Sat => "\u{571F}\u{66DC}\u{65E5}",
            Weekday::Sun => "\u{65E5}\u{66DC}\u{65E5}",
        },
        "zh" => match weekday {
            Weekday::Mon => "\u{661F}\u{671F}\u{4E00}",
            Weekday::Tue => "\u{661F}\u{671F}\u{4E8C}",
            Weekday::Wed => "\u{661F}\u{671F}\u{4E09}",
            Weekday::Thu => "\u{661F}\u{671F}\u{56DB}",
            Weekday::Fri => "\u{661F}\u{671F}\u{4E94}",
            Weekday::Sat => "\u{661F}\u{671F}\u{516D}",
            Weekday::Sun => "\u{661F}\u{671F}\u{65E5}",
        },
        "ko" => match weekday {
            Weekday::Mon => "\u{C6D4}\u{C694}\u{C77C}",
            Weekday::Tue => "\u{D654}\u{C694}\u{C77C}",
            Weekday::Wed => "\u{C218}\u{C694}\u{C77C}",
            Weekday::Thu => "\u{BAA9}\u{C694}\u{C77C}",
            Weekday::Fri => "\u{AE08}\u{C694}\u{C77C}",
            Weekday::Sat => "\u{D1A0}\u{C694}\u{C77C}",
            Weekday::Sun => "\u{C77C}\u{C694}\u{C77C}",
        },
        _ => match weekday {
            Weekday::Mon => "Monday",
            Weekday::Tue => "Tuesday",
            Weekday::Wed => "Wednesday",
            Weekday::Thu => "Thursday",
            Weekday::Fri => "Friday",
            Weekday::Sat => "Saturday",
            Weekday::Sun => "Sunday",
        },
    }
}

fn format_date_medium(dt: &DateTime<Utc>, primary: &str) -> String {
    let abbr = month_abbr(dt.month(), primary);
    let d = dt.day();
    let y = dt.year();
    match primary {
        "fr" | "de" | "es" | "pt" | "it" | "pl" | "cs" | "sk" | "hu" | "ro" | "nl" | "sv"
        | "nb" | "da" | "fi" | "tr" => format!("{} {} {}", d, abbr, y),
        "ja" => format!("{}年{}日", y, abbr),
        "zh" => format!("{}年{}日", y, abbr),
        "ko" => format!("{}년 {} {}일", y, abbr, d),
        _ => format!("{} {}, {}", abbr, d, y),
    }
}

fn format_date_long(dt: &DateTime<Utc>, primary: &str) -> String {
    let full = month_full(dt.month(), primary);
    let d = dt.day();
    let y = dt.year();
    match primary {
        "fr" => format!("{} {} {}", d, full, y),
        "de" => format!("{}. {} {}", d, full, y),
        "es" | "pt" | "it" | "nl" => format!("{} de {} de {}", d, full, y),
        "ja" => format!("{}年{}{}日", y, full, d),
        "zh" => format!("{}年{}{}日", y, full, d),
        "ko" => format!("{}년 {} {}일", y, full, d),
        _ => format!("{} {}, {}", full, d, y),
    }
}

fn format_date_full(dt: &DateTime<Utc>, primary: &str) -> String {
    let day_name = weekday_full(dt.weekday(), primary);
    let long = format_date_long(dt, primary);
    match primary {
        "ja" | "zh" | "ko" => format!("{}({})", long, day_name),
        _ => format!("{}, {}", day_name, long),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_translate_key_found() {
        let mut state = LocaleState::new("en");
        state
            .load_json("en", r#"{"schema_version": 1, "common": {"save": "Save"}}"#)
            .unwrap();
        assert_eq!(state.translate("common.save", "en", "{}"), "Save");
    }

    #[test]
    fn test_default_locale_and_fallback_from_startup() {
        // frame.locale startup: load default (fr), load fallback (en), select fr.
        let mut state = LocaleState::new("en");
        state
            .load_json("fr", r#"{"schema_version": 1, "hello": "Bonjour"}"#)
            .unwrap();
        state
            .load_json(
                "en",
                r#"{"schema_version": 1, "hello": "Hello", "bye": "Goodbye"}"#,
            )
            .unwrap();
        state.set_default_locale("fr");
        assert_eq!(state.default_locale, "fr");
        assert_eq!(state.fallback_locale, "en");
        assert_eq!(state.translate("hello", "fr", "{}"), "Bonjour");
        // Missing from fr -> served from the fallback locale.
        assert_eq!(state.translate("bye", "fr", "{}"), "Goodbye");
        // Requested locale without a bundle -> default first.
        assert_eq!(state.translate("hello", "de", "{}"), "Bonjour");
    }

    #[test]
    fn test_configure_sets_default_fallback_and_detection() {
        let mut state = LocaleState::new("en");
        state
            .load_json("de", r#"{"schema_version": 1, "hello": "Hallo"}"#)
            .unwrap();
        state.configure("fr", "en", Detection::Manual);
        assert_eq!(state.default_locale, "fr");
        assert_eq!(state.fallback_locale, "en");
        assert_eq!(state.detection, Some(Detection::Manual));
        // A later startup locale.set changes the default, not the fallback.
        state.set_default_locale("de");
        assert_eq!(state.default_locale, "de");
        assert_eq!(state.fallback_locale, "en");
        // An empty fallback is the default.
        state.configure("es", "", Detection::Auto);
        assert_eq!(state.fallback_locale, "es");
    }

    #[test]
    fn test_detection_parse() {
        // Updated: convergence decision lib-locale LOC-11 — only auto and manual
        assert_eq!(Detection::parse("auto"), Some(Detection::Auto));
        assert_eq!(Detection::parse("manual"), Some(Detection::Manual));
        for old in ["header", "cookie", "query", "Auto", "session"] {
            assert_eq!(Detection::parse(old), None, "{old}");
        }
    }

    #[test]
    fn test_load_dir_loads_every_json_file() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("en.json"),
            r#"{"schema_version": 1, "a": {"b": "AB"}}"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("pt-BR.json"),
            r#"{"schema_version": 1, "a": {"b": "ab-br"}}"#,
        )
        .unwrap();
        std::fs::write(dir.path().join("notes.txt"), "skip").unwrap();
        let mut state = LocaleState::new("en");
        assert_eq!(
            state.load_dir(dir.path()).unwrap(),
            vec!["en".to_string(), "pt-BR".to_string()]
        );
        assert_eq!(state.translate("a.b", "pt-BR", "{}"), "ab-br");

        // A bad file is reported; the good ones still load.
        std::fs::write(dir.path().join("broken.json"), "{not json").unwrap();
        let mut state = LocaleState::new("en");
        let errors = state.load_dir(dir.path()).unwrap_err();
        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("broken"), "{errors:?}");
        assert_eq!(state.translate("a.b", "en", "{}"), "AB");

        let missing = dir.path().join("nope");
        assert!(LocaleState::new("en").load_dir(&missing).is_err());
    }

    #[test]
    fn test_translate_fallback_to_default() {
        let mut state = LocaleState::new("en");
        state
            .load_json("en", r#"{"schema_version": 1, "common": {"save": "Save"}}"#)
            .unwrap();
        assert_eq!(state.translate("common.save", "fr", "{}"), "Save");
    }

    #[test]
    fn test_translate_key_missing_returns_key() {
        let state = LocaleState::new("en");
        assert_eq!(state.translate("missing.key", "en", "{}"), "missing.key");
    }

    #[test]
    fn test_translate_interpolation() {
        let mut state = LocaleState::new("en");
        state
            .load_json(
                "en",
                r#"{"schema_version": 1, "greeting": "Hello, {name}!"}"#,
            )
            .unwrap();
        assert_eq!(
            state.translate("greeting", "en", r#"{"name": "Alice"}"#),
            "Hello, Alice!"
        );
    }

    #[test]
    fn test_translate_bcp47_prefix() {
        let mut state = LocaleState::new("en");
        state
            .load_json("fr", r#"{"schema_version": 1, "save": "Sauvegarder"}"#)
            .unwrap();
        assert_eq!(state.translate("save", "fr-CA", "{}"), "Sauvegarder");
    }

    #[test]
    fn test_translate_count_en() {
        let mut state = LocaleState::new("en");
        state
            .load_json(
                "en",
                r#"{"schema_version": 1,
            "users_zero": "No users",
            "users_one": "One user",
            "users_other": "{count} users"
        }"#,
            )
            .unwrap();
        assert_eq!(state.translate_count("users", 0, "en", "{}"), "No users");
        assert_eq!(state.translate_count("users", 1, "en", "{}"), "One user");
        assert_eq!(state.translate_count("users", 5, "en", "{}"), "5 users");
    }

    // Decision LOC-08 (clean-server #24): plural forms never mix locales.
    // French has `_other` but no `_zero`; count 0 must use French `_other`,
    // not the English `_zero`.
    #[test]
    fn test_translate_count_zero_stays_in_active_locale() {
        let mut state = LocaleState::new("en");
        state
            .load_json(
                "en",
                r#"{"schema_version": 1, "users_zero": "No users", "users_one": "One user", "users_other": "{count} users"}"#,
            )
            .unwrap();
        state
            .load_json(
                "fr",
                r#"{"schema_version": 1, "users_one": "{count} utilisateur", "users_other": "{count} utilisateurs"}"#,
            )
            .unwrap();
        assert_eq!(
            state.translate_count("users", 0, "fr", "{}"),
            "0 utilisateur"
        );
        assert_eq!(
            state.translate_count("users", 5, "fr", "{}"),
            "5 utilisateurs"
        );
        assert_eq!(
            state.translate_count("users", 0, "fr-CA", "{}"),
            "0 utilisateur"
        );
        // `_zero` overrides 0 in any language when the active locale has it.
        state
            .load_json(
                "fr",
                r#"{"schema_version": 1, "users_zero": "Aucun utilisateur", "users_other": "{count} utilisateurs"}"#,
            )
            .unwrap();
        assert_eq!(
            state.translate_count("users", 0, "fr", "{}"),
            "Aucun utilisateur"
        );
    }

    // Decision LOC-08: when the active locale has no form of the key at all,
    // the fallback locale supplies all forms, with its own plural rules.
    #[test]
    fn test_translate_count_whole_key_falls_back() {
        let mut state = LocaleState::new("en");
        state
            .load_json(
                "en",
                r#"{"schema_version": 1, "users_zero": "No users", "users_one": "One user", "users_other": "{count} users"}"#,
            )
            .unwrap();
        state
            .load_json("fr", r#"{"schema_version": 1, "title": "Titre"}"#)
            .unwrap();
        assert_eq!(state.translate_count("users", 0, "fr", "{}"), "No users");
        assert_eq!(state.translate_count("users", 1, "fr", "{}"), "One user");
        assert_eq!(state.translate_count("missing", 1, "fr", "{}"), "missing");
    }

    #[test]
    fn test_translate_count_fallback_other() {
        let mut state = LocaleState::new("en");
        state
            .load_json(
                "en",
                r#"{"schema_version": 1, "items_one": "One item", "items_other": "{count} items"}"#,
            )
            .unwrap();
        // No _zero: should fall back to _other
        assert_eq!(state.translate_count("items", 0, "en", "{}"), "0 items");
        assert_eq!(state.translate_count("items", 5, "en", "{}"), "5 items");
    }

    #[test]
    fn test_format_number_en() {
        assert_eq!(format_number(1299.99, "en-US", 2, true), "1,299.99");
    }

    #[test]
    fn test_format_number_de() {
        assert_eq!(format_number(1299.99, "de", 2, true), "1.299,99");
    }

    #[test]
    fn test_format_number_no_grouping() {
        assert_eq!(format_number(1299.99, "en", 2, false), "1299.99");
    }

    #[test]
    fn eur_in_de_de_puts_the_sign_after_the_amount() {
        // Issue #21 (LOC-15): CLDR places the sign after the amount.
        assert_eq!(
            format_currency(1299.0, "EUR", "de-DE"),
            "1.299,00\u{00A0}\u{20AC}"
        );
        assert_eq!(
            format_currency(1299.0, "EUR", "fr-FR"),
            "1\u{202F}299,00\u{00A0}\u{20AC}"
        );
        assert_eq!(
            format_currency(1299.0, "EUR", "de-AT"),
            "\u{20AC}\u{00A0}1.299,00"
        );
        assert_eq!(
            format_currency(1299.0, "EUR", "nl-NL"),
            "\u{20AC}\u{00A0}1.299,00"
        );
        assert_eq!(format_currency(1299.0, "EUR", "en-IE"), "\u{20AC}1,299.00");
        assert_eq!(format_currency(5.0, "KWD", "en"), "KWD5.000");
    }

    #[test]
    fn percent_style_scales_and_adds_the_percent_sign() {
        // Issue #22 (LOC-14): `style: percent` was ignored.
        let pct = |v: f64, tag: &str, opts: &str| format_number_checked(v, tag, opts).unwrap();
        assert_eq!(pct(0.5, "en-US", r#"{"style":"percent"}"#), "50%");
        assert_eq!(pct(0.5, "de-DE", r#"{"style":"percent"}"#), "50\u{00A0}%");
        assert_eq!(pct(0.5, "fr", r#"{"style":"percent"}"#), "50\u{202F}%");
        assert_eq!(
            pct(
                0.1234,
                "en",
                r#"{"style":"percent","maximumFractionDigits":1}"#
            ),
            "12.3%"
        );
        assert_eq!(pct(12.5, "en", r#"{"style":"percent"}"#), "1,250%");
    }

    #[test]
    fn number_options_fraction_digits_and_defaults() {
        let num = |v: f64, tag: &str, opts: &str| format_number_checked(v, tag, opts).unwrap();
        assert_eq!(num(1234567.89, "en", "{}"), "1,234,567.89");
        assert_eq!(num(1234567.89, "de-DE", ""), "1.234.567,89");
        assert_eq!(num(1.5, "en", "{}"), "1.50");
        assert_eq!(
            num(
                0.1234,
                "en-US",
                r#"{"minimumFractionDigits":2,"maximumFractionDigits":2}"#
            ),
            "0.12"
        );
        assert_eq!(
            num(
                1.5,
                "en",
                r#"{"minimumFractionDigits":0,"maximumFractionDigits":3}"#
            ),
            "1.5"
        );
        assert_eq!(
            num(
                2.0,
                "de",
                r#"{"minimumFractionDigits":0,"maximumFractionDigits":3}"#
            ),
            "2"
        );
        assert_eq!(num(1299.0, "en", r#"{"useGrouping":false}"#), "1299.00");
    }

    #[test]
    fn unknown_codes_locales_and_options_are_errors() {
        // Issue #23 (LOC-14, LOC-15): no silent formatting.
        assert!(format_currency_checked(5.0, "XXQ", "en").is_err());
        assert!(format_currency_checked(5.0, "EUR", "zz-ZZ").is_err());
        assert!(format_currency_checked(5.0, "EUR", "en-ZZ").is_err());
        assert!(format_currency_checked(5.0, "eur", "de-DE").is_ok());
        assert!(format_number_checked(1.5, "zz-ZZ", "{}").is_err());
        assert!(format_number_checked(1.5, "en", r#"{"style":"currency"}"#).is_err());
        assert!(format_number_checked(1.5, "en", r#"{"precision":2}"#).is_err());
        assert!(format_number_checked(1.5, "en", r#"{"maximumFractionDigits":21}"#).is_err());
        assert!(format_number_checked(1.5, "en", r#"{"maximumFractionDigits":-1}"#).is_err());
        assert!(
            format_number_checked(
                1.5,
                "en",
                r#"{"minimumFractionDigits":3,"maximumFractionDigits":1}"#
            )
            .is_err()
        );
        assert!(format_number_checked(1.5, "en", r#"{"useGrouping":"yes"}"#).is_err());
        assert!(format_number_checked(1.5, "en", "[1]").is_err());
        for good in [
            "en",
            "en-US",
            "de-DE",
            "zh-Hant-TW",
            "es-419",
            "pt_BR",
            "fil-PH",
        ] {
            assert!(check_locale_tag(good).is_ok(), "{good}");
        }
    }

    #[test]
    fn test_format_currency_usd_en() {
        assert_eq!(format_currency(1299.99, "USD", "en-US"), "$1,299.99");
    }

    #[test]
    fn test_format_currency_jpy_no_decimals() {
        assert_eq!(format_currency(1299.0, "JPY", "ja"), "\u{00A5}1,299");
    }

    #[test]
    fn test_format_date_medium_en() {
        // 2026-01-01 00:00:00 UTC = 1735689600
        assert_eq!(format_date(1767225600000, "medium", "en-US"), "Jan 1, 2026");
    }

    #[test]
    fn test_format_date_short_en_us() {
        assert_eq!(format_date(1767225600000, "short", "en-US"), "1/1/26");
    }

    #[test]
    fn test_format_date_long_en() {
        assert_eq!(format_date(1767225600000, "long", "en"), "January 1, 2026");
    }

    #[test]
    fn test_format_date_full_en() {
        assert_eq!(
            format_date(1767225600000, "full", "en"),
            "Thursday, January 1, 2026"
        );
    }

    #[test]
    fn test_format_date_invalid() {
        // Updated: convergence decision lib-locale LOC-16 — timestamps are i64 milliseconds
        assert_eq!(format_date(i64::MAX, "short", "en"), "Invalid Date");
    }

    #[test]
    fn date_timestamp_is_milliseconds() {
        // 2026-01-01 00:00:00.500 UTC; the milliseconds do not change the day.
        assert_eq!(format_date(1767225600500, "medium", "en-US"), "Jan 1, 2026");
        // A seconds value read as milliseconds lands in January 1970.
        assert_eq!(format_date(1767225600, "medium", "en-US"), "Jan 21, 1970");
    }

    #[test]
    fn date_checked_rejects_unknown_style_and_tag() {
        assert_eq!(
            format_date_checked(1767225600000, "short", "en-US").unwrap(),
            "1/1/26"
        );
        assert!(format_date_checked(1767225600000, "weird", "en").is_err());
        assert!(format_date_checked(1767225600000, "", "en").is_err());
        assert!(format_date_checked(1767225600000, "short", "zz-ZZ").is_err());
        assert!(format_date_checked(1767225600000, "short", "").is_err());
    }

    #[test]
    fn catalog_needs_schema_version_one() {
        let mut state = LocaleState::new("en");
        let missing = state.load_json("en", r#"{"a": "A"}"#).unwrap_err();
        assert!(missing.contains("schema_version"), "{missing}");
        for bad in [
            r#"{"schema_version": "1", "a": "A"}"#,
            r#"{"schema_version": 1.0, "a": "A"}"#,
            r#"{"schema_version": null, "a": "A"}"#,
            r#"{"schema_version": 0, "a": "A"}"#,
        ] {
            assert!(state.load_json("en", bad).is_err(), "{bad}");
        }
        let higher = state
            .load_json("en", r#"{"schema_version": 2, "a": "A"}"#)
            .unwrap_err();
        assert!(higher.contains("higher"), "{higher}");
        assert!(state.translations.is_empty());
        state
            .load_json("en", r#"{"schema_version": 1, "a": "A"}"#)
            .unwrap();
        // schema_version is not a translation key.
        assert_eq!(
            state.translate("schema_version", "en", "{}"),
            "schema_version"
        );
        assert_eq!(state.translate("a", "en", "{}"), "A");
    }

    #[test]
    fn catalog_leaves_must_be_strings() {
        let mut state = LocaleState::new("en");
        for (json, kind) in [
            (r#"{"schema_version": 1, "n": 5}"#, "`n`"),
            (r#"{"schema_version": 1, "g": {"on": true}}"#, "`g.on`"),
            (r#"{"schema_version": 1, "x": null}"#, "`x`"),
            (r#"{"schema_version": 1, "l": {"m": ["a"]}}"#, "`l.m`"),
        ] {
            let e = state.load_json("en", json).unwrap_err();
            assert!(e.contains(kind), "{e}");
        }
        assert!(state.load_json("en", "[]").is_err());
        assert!(state.load_json("en", "{not json").is_err());
        // A nested key named schema_version is an ordinary key.
        state
            .load_json(
                "en",
                r#"{"schema_version": 1, "a": {"schema_version": "x"}}"#,
            )
            .unwrap();
        assert_eq!(state.translate("a.schema_version", "en", "{}"), "x");
    }

    #[test]
    fn load_dir_error_names_the_file() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("en.json"), r#"{"a": "A"}"#).unwrap();
        let errors = LocaleState::new("en").load_dir(dir.path()).unwrap_err();
        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("en.json: "), "{errors:?}");
        assert!(errors[0].contains("schema_version"), "{errors:?}");
    }

    #[test]
    fn resolve_loaded_exact_then_primary() {
        let mut state = LocaleState::new("en");
        state
            .load_json("fr", r#"{"schema_version": 1, "a": "A"}"#)
            .unwrap();
        state
            .load_json("pt-BR", r#"{"schema_version": 1, "a": "A"}"#)
            .unwrap();
        assert_eq!(state.resolve_loaded("fr").as_deref(), Some("fr"));
        assert_eq!(state.resolve_loaded("fr-CA").as_deref(), Some("fr"));
        assert_eq!(state.resolve_loaded("pt-BR").as_deref(), Some("pt-BR"));
        assert_eq!(state.resolve_loaded("pt"), None);
        assert_eq!(state.resolve_loaded("xx"), None);
        assert_eq!(state.resolve_loaded(""), None);
    }

    #[test]
    fn fallback_as_json_is_a_html_safe_string_literal() {
        let mut state = LocaleState::new("en");
        state.configure("en", "fr", Detection::Auto);
        assert_eq!(state.fallback_as_json(), "\"fr\"");
        state.configure("en", "a</script>b\u{2028}", Detection::Auto);
        let json = state.fallback_as_json();
        assert!(!json.contains("</"), "{json}");
        assert!(!json.contains('\u{2028}'), "{json}");
        // An empty fallback is the default locale.
        state.configure("de", "", Detection::Auto);
        assert_eq!(state.fallback_as_json(), "\"de\"");
    }

    #[test]
    fn plural_count_is_64_bit() {
        let state = LocaleState::new("en");
        // 2^32 + 1 truncated to 32 bits is 1 ("one"); it must stay "other".
        assert_eq!(plural_category(4_294_967_297, "en", "k", &state), "other");
        assert_eq!(plural_category(-4_294_967_296, "pl", "k", &state), "many");
        let mut s = LocaleState::new("en");
        s.load_json(
            "en",
            r#"{"schema_version": 1, "u_one": "one", "u_other": "{count} users"}"#,
        )
        .unwrap();
        assert_eq!(
            s.translate_count("u", 4_294_967_297, "en", "{}"),
            "4294967297 users"
        );
    }

    #[test]
    fn test_is_rtl() {
        assert!(is_rtl("ar"));
        assert!(is_rtl("ar-SA"));
        assert!(!is_rtl("en"));
        assert!(!is_rtl("fr-CA"));
    }

    #[test]
    fn test_flatten_nested() {
        let mut state = LocaleState::new("en");
        state
            .load_json(
                "en",
                r#"{"schema_version": 1, "users": {"greeting": "Hello", "bye": "Goodbye"}}"#,
            )
            .unwrap();
        assert_eq!(state.translate("users.greeting", "en", "{}"), "Hello");
        assert_eq!(state.translate("users.bye", "en", "{}"), "Goodbye");
    }

    #[test]
    fn test_plural_en() {
        let state = LocaleState::new("en");
        assert_eq!(plural_category(1, "en", "k", &state), "one");
        assert_eq!(plural_category(0, "en", "k", &state), "other");
        assert_eq!(plural_category(5, "en", "k", &state), "other");
    }

    #[test]
    fn test_plural_ru() {
        let state = LocaleState::new("en");
        assert_eq!(plural_category(1, "ru", "k", &state), "one");
        assert_eq!(plural_category(11, "ru", "k", &state), "many");
        assert_eq!(plural_category(2, "ru", "k", &state), "few");
        assert_eq!(plural_category(5, "ru", "k", &state), "many");
    }

    // -----------------------------------------------------------------------
    // bundle_as_json tests
    // -----------------------------------------------------------------------

    #[test]
    fn bundle_as_json_empty_returns_none() {
        let state = LocaleState::new("en");
        assert!(
            state.bundle_as_json().is_none(),
            "fresh LocaleState with no loaded translations must return None"
        );
    }

    #[test]
    fn bundle_as_json_contains_loaded_translations() {
        let mut state = LocaleState::new("en");
        state
            .load_json(
                "en",
                r#"{"schema_version": 1, "greeting": "Hello", "farewell": "Goodbye"}"#,
            )
            .unwrap();
        state
            .load_json(
                "fr",
                r#"{"schema_version": 1, "greeting": "Bonjour", "farewell": "Au revoir"}"#,
            )
            .unwrap();

        let json_str = state
            .bundle_as_json()
            .expect("bundle_as_json must return Some when translations are loaded");

        let parsed: serde_json::Value =
            serde_json::from_str(&json_str).expect("bundle_as_json output must be valid JSON");

        // Both locales present
        assert!(parsed.get("en").is_some(), "JSON must contain 'en' locale");
        assert!(parsed.get("fr").is_some(), "JSON must contain 'fr' locale");

        // Key lookup for English
        assert_eq!(
            parsed["en"]["greeting"],
            serde_json::json!("Hello"),
            "en.greeting must be 'Hello'"
        );
        assert_eq!(
            parsed["en"]["farewell"],
            serde_json::json!("Goodbye"),
            "en.farewell must be 'Goodbye'"
        );

        // Key lookup for French
        assert_eq!(
            parsed["fr"]["greeting"],
            serde_json::json!("Bonjour"),
            "fr.greeting must be 'Bonjour'"
        );
        assert_eq!(
            parsed["fr"]["farewell"],
            serde_json::json!("Au revoir"),
            "fr.farewell must be 'Au revoir'"
        );
    }

    #[test]
    fn bundle_as_json_html_safe() {
        let mut state = LocaleState::new("en");
        // Value contains `</script>` (script-injection attempt) and U+2028 (line separator)
        state
            .load_json(
                "en",
                "{ \"schema_version\": 1, \"xss\": \"</script><script>alert(1)</script>\", \"ls\": \"\u{2028}\" }",
            )
            .unwrap();

        let json_str = state
            .bundle_as_json()
            .expect("bundle_as_json must return Some");

        // The raw `</script>` sequence must not appear in the output
        assert!(
            !json_str.contains("</script>"),
            "bundle_as_json must not emit raw </script> — got: {}",
            json_str
        );

        // U+2028 must not appear as a raw character
        assert!(
            !json_str.contains('\u{2028}'),
            "bundle_as_json must not emit a raw U+2028 line separator — got: {}",
            json_str
        );

        // The output must still be valid JSON after the escaping
        let _parsed: serde_json::Value = serde_json::from_str(&json_str)
            .expect("bundle_as_json output must remain valid JSON after HTML-safety escaping");
    }
}
