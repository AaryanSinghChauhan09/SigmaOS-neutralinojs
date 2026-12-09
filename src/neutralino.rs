//! Neutralinojs domain model: `neutralino.config.json` parsing and
//! security-surface audit.
//!
//! Faithful to Neutralinojs config: `app` (name/version/versionType/
//! port/path/resourcesPath), `security` (csp, cors, unsafeEval/
//! unsafeEvalWithContext, dangerous* flags, allowExternalOrigin),
//! `logging`, `nativeAllowList`, `nativeBlockList`, `cli`, `modes`.
#![forbid(unsafe_code)]
use std::collections::BTreeMap;

/// Parsed Neutralinojs config.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct NeutralinoConfig {
    /// `app.name`.
    pub app_name: Option<String>,
    /// `app.version`.
    pub app_version: Option<String>,
    /// `app.versionType` (release/debug).
    pub version_type: Option<String>,
    /// `app.port`.
    pub port: Option<u16>,
    /// `app.path` (entry HTML).
    pub app_path: Option<String>,
    /// `app.resourcesPath`.
    pub resources_path: Option<String>,
    /// `app.enableServer` / `enableNativeAPI`.
    pub enable_server: Option<bool>,
    pub enable_native_api: Option<bool>,
    /// `security.csp`.
    pub csp: Option<String>,
    /// `security.cors` — true/false or origin string.
    pub cors: Option<String>,
    /// `security.dangerouslyAllowUntrustedHostHeader`.
    pub untrusted_host_header: bool,
    /// `security.allowExternalOrigin`.
    pub allow_external_origin: bool,
    /// `security.unsafeEval` / `unsafeEvalWithContext`.
    pub unsafe_eval: bool,
    pub unsafe_eval_ctx: bool,
    /// `security.dangerouslyAllowLocalFileAccess`? (flag names vary;
    /// we capture `dangerous*` keys generically)
    pub dangerous_flags: Vec<String>,
    /// `logging.enabled`.
    pub logging_enabled: Option<bool>,
    /// `nativeAllowList` entries.
    pub native_allow: Vec<String>,
    /// `nativeBlockList` entries.
    pub native_block: Vec<String>,
    /// `modes` object keys (e.g. "cloud", "ui").
    pub modes: Vec<String>,
    /// Unrecognized top-level keys preserved.
    pub extra_keys: Vec<String>,
}

// ---------- minimal JSON (shared shape) ----------

#[derive(Debug, Clone, PartialEq)]
enum J {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<J>),
    Obj(BTreeMap<String, J>),
}

pub fn parse_json(text: &str) -> Option<J> {
    let b = text.as_bytes();
    let mut p = P { b, i: 0 };
    p.ws();
    let v = p.value()?;
    p.ws();
    Some(v)
}

struct P<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> P<'a> {
    fn ws(&mut self) {
        while self.i < self.b.len() && self.b[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }
    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }
    fn value(&mut self) -> Option<J> {
        self.ws();
        match self.peek()? {
            b'{' => self.obj(),
            b'[' => self.arr(),
            b'"' => self.string().map(J::Str),
            b't' => self.lit(b"true", J::Bool(true)),
            b'f' => self.lit(b"false", J::Bool(false)),
            b'n' => self.lit(b"null", J::Null),
            _ => self.num(),
        }
    }
    fn lit(&mut self, s: &[u8], v: J) -> Option<J> {
        if self.b[self.i..].starts_with(s) {
            self.i += s.len();
            Some(v)
        } else {
            None
        }
    }
    fn num(&mut self) -> Option<J> {
        let start = self.i;
        while self.i < self.b.len()
            && matches!(
                self.b[self.i],
                b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'
            )
        {
            self.i += 1;
        }
        std::str::from_utf8(&self.b[start..self.i])
            .ok()?
            .parse()
            .ok()
            .map(J::Num)
    }
    fn string(&mut self) -> Option<String> {
        if self.peek()? != b'"' {
            return None;
        }
        self.i += 1;
        let mut out = String::new();
        while let Some(c) = self.peek() {
            self.i += 1;
            match c {
                b'"' => return Some(out),
                b'\\' => {
                    let e = self.peek()?;
                    self.i += 1;
                    match e {
                        b'n' => out.push('\n'),
                        b't' => out.push('\t'),
                        b'r' => out.push('\r'),
                        b'u' => {
                            let hex = std::str::from_utf8(self.b.get(self.i..self.i + 4)?).ok()?;
                            let cp = u32::from_str_radix(hex, 16).ok()?;
                            self.i += 4;
                            out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
                        }
                        o => out.push(o as char),
                    }
                }
                _ => out.push(c as char),
            }
        }
        None
    }
    fn obj(&mut self) -> Option<J> {
        self.i += 1;
        let mut map = BTreeMap::new();
        self.ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            return Some(J::Obj(map));
        }
        loop {
            self.ws();
            let k = self.string()?;
            self.ws();
            if self.peek()? != b':' {
                return None;
            }
            self.i += 1;
            let v = self.value()?;
            map.insert(k, v);
            self.ws();
            match self.peek()? {
                b',' => self.i += 1,
                b'}' => {
                    self.i += 1;
                    return Some(J::Obj(map));
                }
                _ => return None,
            }
        }
    }
    fn arr(&mut self) -> Option<J> {
        self.i += 1;
        let mut items = Vec::new();
        self.ws();
        if self.peek() == Some(b']') {
            self.i += 1;
            return Some(J::Arr(items));
        }
        loop {
            items.push(self.value()?);
            self.ws();
            match self.peek()? {
                b',' => self.i += 1,
                b']' => {
                    self.i += 1;
                    return Some(J::Arr(items));
                }
                _ => return None,
            }
        }
    }
}

fn get<'a>(j: &'a J, k: &str) -> Option<&'a J> {
    match j {
        J::Obj(m) => m.get(k),
        _ => None,
    }
}
fn s(j: Option<&J>) -> Option<String> {
    match j {
        Some(J::Str(v)) => Some(v.clone()),
        _ => None,
    }
}
fn b(j: Option<&J>) -> Option<bool> {
    match j {
        Some(J::Bool(v)) => Some(*v),
        _ => None,
    }
}
fn obj(j: Option<&J>) -> Option<&BTreeMap<String, J>> {
    match j {
        Some(J::Obj(m)) => Some(m),
        _ => None,
    }
}
fn arr_strs(j: Option<&J>) -> Vec<String> {
    match j {
        Some(J::Arr(items)) => items.iter().filter_map(|i| s(Some(i))).collect(),
        _ => Vec::new(),
    }
}

/// Parse `neutralino.config.json`.
pub fn config(text: &str) -> Option<NeutralinoConfig> {
    let j = parse_json(text)?;
    let mut c = NeutralinoConfig::default();
    if let Some(app) = obj(get(&j, "app")) {
        c.app_name = app.get("name").and_then(|v| s(Some(v)));
        c.app_version = app.get("version").and_then(|v| s(Some(v)));
        c.version_type = app.get("versionType").and_then(|v| s(Some(v)));
        c.port = match app.get("port") {
            Some(J::Num(v)) => Some(*v as u16),
            _ => None,
        };
        c.app_path = app.get("path").and_then(|v| s(Some(v)));
        c.resources_path = app.get("resourcesPath").and_then(|v| s(Some(v)));
        c.enable_server = app.get("enableServer").and_then(|v| b(Some(v)));
        c.enable_native_api = app.get("enableNativeAPI").and_then(|v| b(Some(v)));
    }
    if let Some(sec) = obj(get(&j, "security")) {
        c.csp = sec.get("csp").and_then(|v| s(Some(v)));
        c.cors = match sec.get("cors") {
            Some(J::Bool(v)) => Some(v.to_string()),
            Some(J::Str(v)) => Some(v.clone()),
            _ => None,
        };
        c.untrusted_host_header = sec
            .get("dangerouslyAllowUntrustedHostHeader")
            .and_then(|v| b(Some(v)))
            .unwrap_or(false);
        c.allow_external_origin = sec
            .get("allowExternalOrigin")
            .and_then(|v| b(Some(v)))
            .unwrap_or(false);
        c.unsafe_eval = sec
            .get("unsafeEval")
            .and_then(|v| b(Some(v)))
            .unwrap_or(false);
        c.unsafe_eval_ctx = sec
            .get("unsafeEvalWithContext")
            .and_then(|v| b(Some(v)))
            .unwrap_or(false);
        c.dangerous_flags = sec
            .keys()
            .filter(|k| k.to_lowercase().contains("danger"))
            .cloned()
            .collect();
    }
    if let Some(log) = obj(get(&j, "logging")) {
        c.logging_enabled = log.get("enabled").and_then(|v| b(Some(v)));
    }
    c.native_allow = arr_strs(get(&j, "nativeAllowList"));
    c.native_block = arr_strs(get(&j, "nativeBlockList"));
    if let Some(modes) = obj(get(&j, "modes")) {
        c.modes = modes.keys().cloned().collect();
    }
    // top-level keys we didn't consume
    let known = [
        "app",
        "security",
        "logging",
        "nativeAllowList",
        "nativeBlockList",
        "cli",
        "modes",
        "extensions",
        "version",
    ];
    if let J::Obj(top) = &j {
        c.extra_keys = top
            .keys()
            .filter(|k| !known.contains(&k.as_str()))
            .cloned()
            .collect();
    }
    Some(c)
}

/// Security audit — warnings for dangerous config (empty = clean).
pub fn security_warnings(c: &NeutralinoConfig) -> Vec<String> {
    let mut w = Vec::new();
    if c.untrusted_host_header {
        w.push("dangerouslyAllowUntrustedHostHeader: Host header spoofing possible".into());
    }
    if c.allow_external_origin {
        w.push("allowExternalOrigin: any origin may call Neutralino APIs".into());
    }
    if c.unsafe_eval {
        w.push("unsafeEval: remote string eval enabled".into());
    }
    if c.unsafe_eval_ctx {
        w.push("unsafeEvalWithContext: eval in window context enabled".into());
    }
    for f in &c.dangerous_flags {
        if !matches!(f.as_str(), "dangerouslyAllowUntrustedHostHeader") {
            w.push(format!("dangerous security flag enabled: {f}"));
        }
    }
    if c.enable_server == Some(false) {
        w.push("enableServer=false: native APIs unreachable — app degraded".into());
    }
    w
}

#[cfg(test)]
mod tests {
    use super::*;

    const CFG: &str = r#"{
        "app": {
            "name": "MyApp",
            "version": "1.0.0",
            "versionType": "release",
            "port": 8080,
            "path": "/resources/index.html",
            "resourcesPath": "/resources/",
            "enableServer": true,
            "enableNativeAPI": true
        },
        "security": {
            "csp": "default-src 'self'",
            "cors": true,
            "dangerouslyAllowUntrustedHostHeader": false
        },
        "nativeAllowList": ["app.*", "os.*"],
        "nativeBlockList": ["filesystem.*"],
        "logging": { "enabled": true },
        "modes": { "cloud": {}, "ui": {} },
        "customField": 42
    }"#;

    #[test]
    fn parses_config() {
        let c = config(CFG).unwrap();
        assert_eq!(c.app_name.as_deref(), Some("MyApp"));
        assert_eq!(c.port, Some(8080));
        assert_eq!(c.app_path.as_deref(), Some("/resources/index.html"));
        assert_eq!(c.csp.as_deref(), Some("default-src 'self'"));
        assert_eq!(c.cors.as_deref(), Some("true"));
        assert_eq!(c.native_allow, vec!["app.*", "os.*"]);
        assert_eq!(c.native_block, vec!["filesystem.*"]);
        assert_eq!(c.modes, vec!["cloud", "ui"]);
        assert!(c.extra_keys.contains(&"customField".to_string()));
    }

    #[test]
    fn security_warnings_clean() {
        let c = config(CFG).unwrap();
        assert!(security_warnings(&c).is_empty());
    }

    #[test]
    fn security_warnings_flags() {
        let c = config(
            r#"{"security":{"allowExternalOrigin":true,"unsafeEval":true,"dangerouslyAllowUntrustedHostHeader":true}}"#,
        )
        .unwrap();
        assert_eq!(security_warnings(&c).len(), 3);
    }

    #[test]
    fn defaults() {
        let c = config("{}").unwrap();
        assert!(c.app_name.is_none());
        assert!(!c.unsafe_eval);
        assert!(security_warnings(&c).is_empty());
    }
}
