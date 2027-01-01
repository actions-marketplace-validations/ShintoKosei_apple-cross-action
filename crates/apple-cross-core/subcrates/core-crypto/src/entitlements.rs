// SPDX-License-Identifier: Apache-2.0
//! F27 Entitlements Sanitizer (`apple-cross-core entitlements-sanitize`).
//!
//! Pure-Rust XML `<plist>` & `.mobileprovision` CMS parser/serializer:
//! - Expands `$(AppIdentifierPrefix)`, `$(TeamIdentifierPrefix)`,
//!   `$(CFBundleIdentifier)`, and `$(PRODUCT_BUNDLE_IDENTIFIER)` variables.
//! - `adhoc` mode: **retains** expanded `com.apple.security.application-groups`
//!   and `keychain-access-groups` for `containermanagerd`/`cfprefsd` container
//!   activation while stripping cloud-portal-only keys unless `--preserve-raw`.
//! - `profile` mode: extracts the embedded XML plist from a `.mobileprovision`
//!   CMS envelope, resolves real `<TEAM>.` prefix, and aligns/trims entitlements
//!   to the provisioning profile whitelist.

use memchr::memmem;
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

const PORTAL_ONLY_EXACT_KEYS: &[&str] = &[
    "aps-environment",
    "application-identifier",
    "beta-reports-active",
    "com.apple.developer.applesignin",
    "com.apple.developer.associated-domains",
    "com.apple.developer.authentication-services.autofill-credential-provider",
    "com.apple.developer.ClassKit-environment",
    "com.apple.developer.default-data-protection",
    "com.apple.developer.devicecheck.appattest-environment",
    "com.apple.developer.game-center",
    "com.apple.developer.group-session",
    "com.apple.developer.homekit",
    "com.apple.developer.in-app-payments",
    "com.apple.developer.increased-memory-limit",
    "com.apple.developer.managed-app-distribution.install-ui",
    "com.apple.developer.pass-type-identifiers",
    "com.apple.developer.push-to-talk",
    "com.apple.developer.siri",
    "com.apple.developer.sustained-execution",
    "com.apple.developer.team-identifier",
    "com.apple.developer.weatherkit",
    "inter-app-audio",
];

const PORTAL_ONLY_PREFIXES: &[&str] = &[
    "com.apple.developer.associated-domains.",
    "com.apple.developer.carplay-",
    "com.apple.developer.driverkit",
    "com.apple.developer.healthkit",
    "com.apple.developer.icloud-",
    "com.apple.developer.journal.",
    "com.apple.developer.kernel.",
    "com.apple.developer.networking.",
    "com.apple.developer.nfc.",
    "com.apple.developer.ubiquity-",
    "com.apple.developer.usernotifications.",
];

pub fn is_portal_only_entitlement(key: &str) -> bool {
    if PORTAL_ONLY_EXACT_KEYS.contains(&key) {
        return true;
    }
    for prefix in PORTAL_ONLY_PREFIXES {
        if key.starts_with(prefix) {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone, PartialEq)]
pub enum PlistVal {
    Dict(Vec<(String, PlistVal)>),
    Array(Vec<PlistVal>),
    String(String),
    Bool(bool),
    Integer(i64),
    Real(String),
    Data(String),
    Date(String),
}

impl PlistVal {
    pub fn as_dict(&self) -> Option<&[(String, PlistVal)]> {
        match self {
            PlistVal::Dict(entries) => Some(entries),
            _ => None,
        }
    }

    pub fn dict_get(&self, key: &str) -> Option<&PlistVal> {
        if let PlistVal::Dict(entries) = self {
            for (k, v) in entries {
                if k == key {
                    return Some(v);
                }
            }
        }
        None
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            PlistVal::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_array_strings(&self) -> Vec<String> {
        match self {
            PlistVal::Array(items) => items
                .iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect(),
            _ => Vec::new(),
        }
    }
}

fn unescape_xml(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    let bytes = s.as_bytes();
    while i < bytes.len() {
        if bytes[i] == b'&' {
            if let Some(semi) = s[i..].find(';') {
                let ent = &s[i + 1..i + semi];
                match ent {
                    "amp" => {
                        out.push('&');
                        i += semi + 1;
                        continue;
                    }
                    "lt" => {
                        out.push('<');
                        i += semi + 1;
                        continue;
                    }
                    "gt" => {
                        out.push('>');
                        i += semi + 1;
                        continue;
                    }
                    "quot" => {
                        out.push('"');
                        i += semi + 1;
                        continue;
                    }
                    "apos" => {
                        out.push('\'');
                        i += semi + 1;
                        continue;
                    }
                    _ => {
                        if let Some(hex) = ent.strip_prefix("#x") {
                            if let Ok(code) = u32::from_str_radix(hex, 16) {
                                if let Some(ch) = char::from_u32(code) {
                                    out.push(ch);
                                    i += semi + 1;
                                    continue;
                                }
                            }
                        } else if let Some(dec) = ent.strip_prefix('#') {
                            if let Ok(code) = dec.parse::<u32>() {
                                if let Some(ch) = char::from_u32(code) {
                                    out.push(ch);
                                    i += semi + 1;
                                    continue;
                                }
                            }
                        }
                    }
                }
            }
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn escape_xml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

fn skip_ws_and_meta(s: &str, pos: &mut usize) {
    let bytes = s.as_bytes();
    while *pos < bytes.len() {
        while *pos < bytes.len() && bytes[*pos].is_ascii_whitespace() {
            *pos += 1;
        }
        if s[*pos..].starts_with("<!--") {
            if let Some(end) = s[*pos + 4..].find("-->") {
                *pos += 4 + end + 3;
                continue;
            }
        }
        if s[*pos..].starts_with("<?") || s[*pos..].starts_with("<!") {
            if let Some(end) = s[*pos..].find('>') {
                *pos += end + 1;
                continue;
            }
        }
        break;
    }
}

fn read_tag(s: &str, pos: &mut usize) -> Option<String> {
    skip_ws_and_meta(s, pos);
    if !s[*pos..].starts_with('<') {
        return None;
    }
    let end = s[*pos..].find('>')?;
    let tag = s[*pos + 1..*pos + end].trim().to_string();
    *pos += end + 1;
    Some(tag)
}

fn read_until_close(s: &str, pos: &mut usize, close_tag: &str) -> Result<String, String> {
    let needle = format!("</{close_tag}>");
    let rel = s[*pos..]
        .find(&needle)
        .ok_or_else(|| format!("Unclosed XML plist tag <{close_tag}>"))?;
    let inner = s[*pos..*pos + rel].to_string();
    *pos += rel + needle.len();
    Ok(inner)
}

fn parse_plist_node(s: &str, pos: &mut usize) -> Result<PlistVal, String> {
    let tag = read_tag(s, pos).ok_or_else(|| "Unexpected end of XML plist".to_string())?;
    let tag_name = tag
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim_end_matches('/');
    let self_closing = tag.ends_with('/');

    match tag_name {
        "true" => Ok(PlistVal::Bool(true)),
        "false" => Ok(PlistVal::Bool(false)),
        "string" => {
            if self_closing {
                Ok(PlistVal::String(String::new()))
            } else {
                Ok(PlistVal::String(unescape_xml(&read_until_close(
                    s, pos, "string",
                )?)))
            }
        }
        "integer" => {
            let txt = if self_closing {
                "0".to_string()
            } else {
                read_until_close(s, pos, "integer")?
            };
            let n = txt
                .trim()
                .parse::<i64>()
                .map_err(|e| format!("Invalid <integer> {txt:?}: {e}"))?;
            Ok(PlistVal::Integer(n))
        }
        "real" => {
            let txt = if self_closing {
                "0.0".to_string()
            } else {
                read_until_close(s, pos, "real")?
            };
            Ok(PlistVal::Real(txt.trim().to_string()))
        }
        "data" => {
            let txt = if self_closing {
                String::new()
            } else {
                read_until_close(s, pos, "data")?
            };
            Ok(PlistVal::Data(txt.trim().to_string()))
        }
        "date" => {
            let txt = if self_closing {
                String::new()
            } else {
                read_until_close(s, pos, "date")?
            };
            Ok(PlistVal::Date(txt.trim().to_string()))
        }
        "array" => {
            let mut items = Vec::new();
            if self_closing {
                return Ok(PlistVal::Array(items));
            }
            loop {
                skip_ws_and_meta(s, pos);
                if s[*pos..].starts_with("</array>") {
                    *pos += "</array>".len();
                    break;
                }
                if *pos >= s.len() {
                    return Err("Unclosed <array> in XML plist".to_string());
                }
                items.push(parse_plist_node(s, pos)?);
            }
            Ok(PlistVal::Array(items))
        }
        "dict" => {
            let mut entries = Vec::new();
            if self_closing {
                return Ok(PlistVal::Dict(entries));
            }
            loop {
                skip_ws_and_meta(s, pos);
                if s[*pos..].starts_with("</dict>") {
                    *pos += "</dict>".len();
                    break;
                }
                if *pos >= s.len() {
                    return Err("Unclosed <dict> in XML plist".to_string());
                }
                let ktag = read_tag(s, pos)
                    .ok_or_else(|| "Expected <key> inside <dict>".to_string())?;
                if ktag != "key" {
                    return Err(format!("Expected <key> inside <dict>, got <{ktag}>"));
                }
                let key = unescape_xml(&read_until_close(s, pos, "key")?);
                let val = parse_plist_node(s, pos)?;
                entries.push((key, val));
            }
            Ok(PlistVal::Dict(entries))
        }
        other => Err(format!("Unsupported XML plist element <{other}>")),
    }
}

pub fn parse_xml_plist(xml: &str) -> Result<PlistVal, String> {
    let mut pos = 0usize;
    loop {
        skip_ws_and_meta(xml, &mut pos);
        if pos >= xml.len() {
            return Err("Empty XML plist".to_string());
        }
        if xml[pos..].starts_with("<plist") {
            let end = xml[pos..]
                .find('>')
                .ok_or_else(|| "Malformed <plist> opening tag".to_string())?;
            pos += end + 1;
            break;
        }
        if xml[pos..].starts_with("<dict") {
            break;
        }
        pos += 1;
    }
    parse_plist_node(xml, &mut pos)
}

fn render_plist_val(val: &PlistVal, indent: usize, out: &mut String) {
    let pad = "\t".repeat(indent);
    match val {
        PlistVal::Bool(true) => {
            out.push_str(&pad);
            out.push_str("<true/>\n");
        }
        PlistVal::Bool(false) => {
            out.push_str(&pad);
            out.push_str("<false/>\n");
        }
        PlistVal::String(s) => {
            out.push_str(&pad);
            out.push_str("<string>");
            out.push_str(&escape_xml(s));
            out.push_str("</string>\n");
        }
        PlistVal::Integer(n) => {
            out.push_str(&pad);
            out.push_str(&format!("<integer>{n}</integer>\n"));
        }
        PlistVal::Real(r) => {
            out.push_str(&pad);
            out.push_str("<real>");
            out.push_str(&escape_xml(r));
            out.push_str("</real>\n");
        }
        PlistVal::Data(d) => {
            out.push_str(&pad);
            out.push_str("<data>");
            out.push_str(d);
            out.push_str("</data>\n");
        }
        PlistVal::Date(d) => {
            out.push_str(&pad);
            out.push_str("<date>");
            out.push_str(&escape_xml(d));
            out.push_str("</date>\n");
        }
        PlistVal::Array(items) => {
            out.push_str(&pad);
            if items.is_empty() {
                out.push_str("<array/>\n");
            } else {
                out.push_str("<array>\n");
                for it in items {
                    render_plist_val(it, indent + 1, out);
                }
                out.push_str(&pad);
                out.push_str("</array>\n");
            }
        }
        PlistVal::Dict(entries) => {
            out.push_str(&pad);
            if entries.is_empty() {
                out.push_str("<dict/>\n");
            } else {
                out.push_str("<dict>\n");
                let child_pad = "\t".repeat(indent + 1);
                for (k, v) in entries {
                    out.push_str(&child_pad);
                    out.push_str("<key>");
                    out.push_str(&escape_xml(k));
                    out.push_str("</key>\n");
                    render_plist_val(v, indent + 1, out);
                }
                out.push_str(&pad);
                out.push_str("</dict>\n");
            }
        }
    }
}

pub fn render_xml_plist(root: &PlistVal) -> String {
    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n",
    );
    render_plist_val(root, 0, &mut out);
    out.push_str("</plist>\n");
    out
}

/// Extract embedded XML `<plist>...</plist>` from a binary/CMS `.mobileprovision` file.
pub fn extract_plist_xml_from_mobileprovision(bytes: &[u8]) -> Result<String, String> {
    let start = memmem::find(bytes, b"<?xml")
        .or_else(|| memmem::find(bytes, b"<plist"))
        .ok_or_else(|| "No embedded XML plist found in .mobileprovision".to_string())?;
    let end_rel = memmem::find(&bytes[start..], b"</plist>")
        .ok_or_else(|| "Unterminated </plist> in .mobileprovision".to_string())?;
    let slice = &bytes[start..start + end_rel + b"</plist>".len()];
    Ok(String::from_utf8_lossy(slice)
        .replace("\r\n", "\n")
        .replace('\r', "\n"))
}

fn expand_str_vars(raw: &str, team_prefix: &str, bundle_id: &str) -> String {
    let mut s = raw
        .replace("$(AppIdentifierPrefix)", team_prefix)
        .replace("${AppIdentifierPrefix}", team_prefix)
        .replace("$(TeamIdentifierPrefix)", team_prefix)
        .replace("${TeamIdentifierPrefix}", team_prefix);
    if !bundle_id.is_empty() {
        s = s
            .replace("$(CFBundleIdentifier)", bundle_id)
            .replace("${CFBundleIdentifier}", bundle_id)
            .replace("$(PRODUCT_BUNDLE_IDENTIFIER)", bundle_id)
            .replace("${PRODUCT_BUNDLE_IDENTIFIER}", bundle_id);
    }
    s
}

fn expand_plist_val(val: &PlistVal, team_prefix: &str, bundle_id: &str) -> PlistVal {
    match val {
        PlistVal::String(s) => PlistVal::String(expand_str_vars(s, team_prefix, bundle_id)),
        PlistVal::Array(items) => PlistVal::Array(
            items
                .iter()
                .map(|it| expand_plist_val(it, team_prefix, bundle_id))
                .collect(),
        ),
        PlistVal::Dict(entries) => PlistVal::Dict(
            entries
                .iter()
                .map(|(k, v)| (k.clone(), expand_plist_val(v, team_prefix, bundle_id)))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn matches_profile_pattern(pattern: &str, value: &str) -> bool {
    if pattern == "*" || pattern == value {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return value.starts_with(prefix);
    }
    false
}

#[derive(Debug, Clone)]
pub struct EntitlementsSanitizeConfig {
    pub input: PathBuf,
    pub output: PathBuf,
    pub mode: String, // "adhoc" or "profile"
    pub bundle_id: String,
    pub team_id: String,
    pub profile: Option<PathBuf>,
    pub preserve_raw: bool,
}

#[derive(Debug, Serialize)]
pub struct EntitlementsSanitizeReport {
    pub ok: bool,
    pub mode: String,
    pub input: String,
    pub output: String,
    pub bundle_id: String,
    pub team_id: String,
    pub preserve_raw: bool,
    pub retained_keys: Vec<String>,
    pub stripped_keys: Vec<String>,
    pub application_groups: Vec<String>,
    pub keychain_access_groups: Vec<String>,
    pub elapsed_ms: f64,
}

pub fn run_entitlements_sanitize(
    cfg: &EntitlementsSanitizeConfig,
) -> Result<EntitlementsSanitizeReport, String> {
    let t0 = Instant::now();
    let mode = cfg.mode.trim().to_ascii_lowercase();
    if mode != "adhoc" && mode != "profile" {
        return Err(format!(
            "Invalid --mode {:?} (expected 'adhoc' or 'profile')",
            cfg.mode
        ));
    }

    let raw_in = fs::read(&cfg.input)
        .map_err(|e| format!("Failed reading entitlements {}: {e}", cfg.input.display()))?;
    let in_xml = if memmem::find(&raw_in, b"<plist").is_some() {
        extract_plist_xml_from_mobileprovision(&raw_in)?
    } else {
        String::from_utf8_lossy(&raw_in)
            .replace("\r\n", "\n")
            .replace('\r', "\n")
    };
    let parsed_in = parse_xml_plist(&in_xml)?;
    let in_entries = parsed_in
        .as_dict()
        .ok_or_else(|| format!("Root element in {} must be <dict>", cfg.input.display()))?;

    let mut effective_team_id = cfg.team_id.trim().trim_end_matches('.').to_string();
    let mut profile_entitlements: Option<BTreeMap<String, PlistVal>> = None;

    if mode == "profile" {
        let prof_path = cfg.profile.as_deref().ok_or_else(|| {
            "entitlements-sanitize --mode profile requires --profile <mobileprovision>".to_string()
        })?;
        let prof_bytes = fs::read(prof_path)
            .map_err(|e| format!("Failed reading profile {}: {e}", prof_path.display()))?;
        let prof_xml = extract_plist_xml_from_mobileprovision(&prof_bytes)?;
        let prof_root = parse_xml_plist(&prof_xml)?;

        if effective_team_id.is_empty() {
            if let Some(prefixes) = prof_root.dict_get("ApplicationIdentifierPrefix") {
                if let Some(first) = prefixes.as_array_strings().into_iter().next() {
                    effective_team_id = first.trim().trim_end_matches('.').to_string();
                }
            }
        }
        if effective_team_id.is_empty() {
            if let Some(teams) = prof_root.dict_get("TeamIdentifier") {
                if let Some(first) = teams.as_array_strings().into_iter().next() {
                    effective_team_id = first.trim().trim_end_matches('.').to_string();
                }
            }
        }

        let ent_node = prof_root
            .dict_get("Entitlements")
            .ok_or_else(|| "Provisioning profile is missing <key>Entitlements</key>".to_string())?;
        let ent_dict = ent_node
            .as_dict()
            .ok_or_else(|| "Provisioning profile Entitlements must be <dict>".to_string())?;
        let mut wl = BTreeMap::new();
        for (k, v) in ent_dict {
            wl.insert(k.clone(), v.clone());
        }
        profile_entitlements = Some(wl);
    }

    let team_prefix = if effective_team_id.is_empty() {
        String::new()
    } else {
        format!("{effective_team_id}.")
    };

    let mut retained_map: BTreeMap<String, PlistVal> = BTreeMap::new();
    let mut stripped_keys: Vec<String> = Vec::new();

    for (k, raw_v) in in_entries {
        let expanded = expand_plist_val(raw_v, &team_prefix, &cfg.bundle_id);
        if cfg.preserve_raw {
            retained_map.insert(k.clone(), expanded);
            continue;
        }
        if mode == "adhoc" {
            if k == "com.apple.security.application-groups" || k == "keychain-access-groups" {
                retained_map.insert(k.clone(), expanded);
            } else if is_portal_only_entitlement(k) {
                stripped_keys.push(k.clone());
            } else {
                retained_map.insert(k.clone(), expanded);
            }
        } else if let Some(ref wl) = profile_entitlements {
            if let Some(allowed) = wl.get(k) {
                let aligned = match (k.as_str(), &expanded, allowed) {
                    ("application-identifier", _, PlistVal::String(pat)) => {
                        if pat.ends_with(".*") && !cfg.bundle_id.is_empty() && !team_prefix.is_empty()
                        {
                            PlistVal::String(format!("{team_prefix}{}", cfg.bundle_id))
                        } else {
                            PlistVal::String(pat.clone())
                        }
                    }
                    ("com.apple.developer.team-identifier", _, PlistVal::String(tid)) => {
                        PlistVal::String(tid.clone())
                    }
                    // Profile-owned scalar environment flags: concrete profile value overrides local debug value
                    // (e.g., `aps-environment`: app's `development` -> profile's `production` for TestFlight/App Store).
                    (
                        "aps-environment"
                        | "com.apple.developer.aps-environment"
                        | "get-task-allow"
                        | "beta-reports-active",
                        _,
                        PlistVal::String(p_str),
                    ) if p_str != "*" => PlistVal::String(p_str.clone()),
                    (
                        "get-task-allow" | "beta-reports-active",
                        _,
                        PlistVal::Bool(p_bool),
                    ) => PlistVal::Bool(*p_bool),
                    // Wildcard `<string>*</string>` grant in profile for array-valued app capabilities
                    // (e.g. `com.apple.developer.associated-domains`): keep app's concrete domains, never sign literal `*`!
                    (_, PlistVal::Array(req_items), PlistVal::String(pat)) if pat == "*" => {
                        let kept: Vec<PlistVal> = req_items
                            .iter()
                            .filter(|it| it.as_str() != Some("*"))
                            .cloned()
                            .collect();
                        PlistVal::Array(kept)
                    }
                    (_, PlistVal::Array(req_items), PlistVal::Array(wl_items)) => {
                        let pats: Vec<String> = wl_items
                            .iter()
                            .filter_map(|x| x.as_str().map(|s| s.to_string()))
                            .collect();
                        let mut kept = Vec::new();
                        let mut seen = HashSet::new();
                        for it in req_items {
                            if let PlistVal::String(s) = it {
                                // Never sign a bare `*` literal into capability arrays (`associated-domains`, `applesignin`)
                                if s != "*"
                                    && pats.iter().any(|p| matches_profile_pattern(p, s))
                                    && seen.insert(s.clone())
                                {
                                    kept.push(PlistVal::String(s.clone()));
                                }
                            } else {
                                kept.push(it.clone());
                            }
                        }
                        PlistVal::Array(kept)
                    }
                    (_, PlistVal::String(s), PlistVal::String(pat)) if pat != "*" && s == "*" => {
                        PlistVal::String(pat.clone())
                    }
                    _ => expanded,
                };
                retained_map.insert(k.clone(), aligned);
            } else {
                stripped_keys.push(k.clone());
            }
        }
    }

    // In profile mode, ensure canonical profile identity keys are populated
    if mode == "profile" && !cfg.preserve_raw {
        if let Some(ref wl) = profile_entitlements {
            if !retained_map.contains_key("application-identifier") {
                if let Some(PlistVal::String(pat)) = wl.get("application-identifier") {
                    let val = if pat.ends_with(".*")
                        && !cfg.bundle_id.is_empty()
                        && !team_prefix.is_empty()
                    {
                        format!("{team_prefix}{}", cfg.bundle_id)
                    } else {
                        pat.clone()
                    };
                    retained_map.insert("application-identifier".to_string(), PlistVal::String(val));
                }
            }
            if !retained_map.contains_key("com.apple.developer.team-identifier") {
                if let Some(tid) = wl.get("com.apple.developer.team-identifier") {
                    retained_map.insert("com.apple.developer.team-identifier".to_string(), tid.clone());
                } else if !effective_team_id.is_empty() {
                    retained_map.insert(
                        "com.apple.developer.team-identifier".to_string(),
                        PlistVal::String(effective_team_id.clone()),
                    );
                }
            }
            for mandatory_bool_key in ["get-task-allow", "beta-reports-active"] {
                if let std::collections::btree_map::Entry::Vacant(e) =
                    retained_map.entry(mandatory_bool_key.to_string())
                {
                    if let Some(v @ PlistVal::Bool(_)) = wl.get(mandatory_bool_key) {
                        e.insert(v.clone());
                    }
                }
            }
        }
    }

    stripped_keys.sort();
    let retained_keys: Vec<String> = retained_map.keys().cloned().collect();
    let application_groups = retained_map
        .get("com.apple.security.application-groups")
        .map(PlistVal::as_array_strings)
        .unwrap_or_default();
    let keychain_access_groups = retained_map
        .get("keychain-access-groups")
        .map(PlistVal::as_array_strings)
        .unwrap_or_default();

    let out_entries: Vec<(String, PlistVal)> = retained_map.into_iter().collect();
    let xml_out = render_xml_plist(&PlistVal::Dict(out_entries));

    if let Some(parent) = cfg.output.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                format!("Failed creating output dir {}: {e}", parent.display())
            })?;
        }
    }
    fs::write(&cfg.output, xml_out.as_bytes())
        .map_err(|e| format!("Failed writing sanitized entitlements {}: {e}", cfg.output.display()))?;

    Ok(EntitlementsSanitizeReport {
        ok: true,
        mode,
        input: cfg.input.to_string_lossy().into_owned(),
        output: cfg.output.to_string_lossy().into_owned(),
        bundle_id: cfg.bundle_id.clone(),
        team_id: effective_team_id,
        preserve_raw: cfg.preserve_raw,
        retained_keys,
        stripped_keys,
        application_groups,
        keychain_access_groups,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "apple-cross-ent-{tag}-{}-{}",
            core_macho::constants::safe_process_id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn adhoc_mode_retains_app_groups_and_keychain_and_strips_portal_keys() {
        let tmp = make_tmp("adhoc");
        let in_p = tmp.join("ElementX.entitlements");
        let out_p = tmp.join("sanitized.entitlements");
        let raw = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>aps-environment</key>
    <string>development</string>
    <key>com.apple.developer.associated-domains</key>
    <array><string>applinks:element.io</string></array>
    <key>com.apple.developer.usernotifications.filtering</key>
    <true/>
    <key>com.apple.developer.icloud-services</key>
    <array><string>CloudKit</string></array>
    <key>com.apple.developer.applesignin</key>
    <array><string>Default</string></array>
    <key>com.apple.security.application-groups</key>
    <array><string>group.$(CFBundleIdentifier)</string></array>
    <key>keychain-access-groups</key>
    <array><string>$(AppIdentifierPrefix)$(PRODUCT_BUNDLE_IDENTIFIER)</string></array>
    <key>get-task-allow</key>
    <true/>
</dict>
</plist>
"#;
        fs::write(&in_p, raw).unwrap();

        let rep = run_entitlements_sanitize(&EntitlementsSanitizeConfig {
            input: in_p.clone(),
            output: out_p.clone(),
            mode: "adhoc".to_string(),
            bundle_id: "io.element.elementx".to_string(),
            team_id: String::new(),
            profile: None,
            preserve_raw: false,
        })
        .unwrap();

        assert!(rep.ok);
        assert_eq!(rep.application_groups, vec!["group.io.element.elementx"]);
        assert_eq!(rep.keychain_access_groups, vec!["io.element.elementx"]);
        assert!(rep.retained_keys.contains(&"get-task-allow".to_string()));
        assert!(rep.stripped_keys.contains(&"aps-environment".to_string()));
        assert!(rep
            .stripped_keys
            .contains(&"com.apple.developer.associated-domains".to_string()));
        assert!(rep
            .stripped_keys
            .contains(&"com.apple.developer.usernotifications.filtering".to_string()));
        assert!(rep
            .stripped_keys
            .contains(&"com.apple.developer.icloud-services".to_string()));
        assert!(rep
            .stripped_keys
            .contains(&"com.apple.developer.applesignin".to_string()));

        let out_txt = fs::read_to_string(&out_p).unwrap();
        assert!(!out_txt.contains('\r'));
        assert!(out_txt.contains("group.io.element.elementx"));
        assert!(!out_txt.contains("aps-environment"));

        // --preserve-raw retains portal keys while still expanding variables
        let raw_out = tmp.join("raw.entitlements");
        let rep_raw = run_entitlements_sanitize(&EntitlementsSanitizeConfig {
            input: in_p,
            output: raw_out,
            mode: "adhoc".to_string(),
            bundle_id: "io.element.elementx".to_string(),
            team_id: "TEAM123456".to_string(),
            profile: None,
            preserve_raw: true,
        })
        .unwrap();
        assert!(rep_raw.stripped_keys.is_empty());
        assert!(rep_raw.retained_keys.contains(&"aps-environment".to_string()));
        assert_eq!(
            rep_raw.keychain_access_groups,
            vec!["TEAM123456.io.element.elementx"]
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn profile_mode_extracts_cms_mobileprovision_and_aligns_to_whitelist() {
        let tmp = make_tmp("profile");
        let in_p = tmp.join("App.entitlements");
        let prof_p = tmp.join("dev.mobileprovision");
        let out_p = tmp.join("aligned.entitlements");

        let raw_ent = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>aps-environment</key>
    <string>production</string>
    <key>com.apple.developer.applesignin</key>
    <array><string>Default</string></array>
    <key>com.apple.security.application-groups</key>
    <array>
        <string>group.io.element.elementx</string>
        <string>group.unauthorized.other</string>
    </array>
    <key>keychain-access-groups</key>
    <array><string>$(AppIdentifierPrefix)$(CFBundleIdentifier)</string></array>
</dict>
</plist>
"#;
        fs::write(&in_p, raw_ent).unwrap();

        let prof_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>Name</key><string>ElementX Dev</string>
    <key>ApplicationIdentifierPrefix</key><array><string>ABCD123456</string></array>
    <key>TeamIdentifier</key><array><string>ABCD123456</string></array>
    <key>Entitlements</key>
    <dict>
        <key>application-identifier</key><string>ABCD123456.*</string>
        <key>com.apple.developer.team-identifier</key><string>ABCD123456</string>
        <key>aps-environment</key><string>development</string>
        <key>com.apple.security.application-groups</key>
        <array><string>group.io.element.*</string></array>
        <key>keychain-access-groups</key>
        <array><string>ABCD123456.*</string></array>
    </dict>
</dict>
</plist>"#;
        let mut fake_cms = vec![0x30, 0x82, 0x05, 0x00, 0x06, 0x09, 0x2A, 0x86];
        fake_cms.extend_from_slice(prof_xml.as_bytes());
        fake_cms.extend_from_slice(&[0x31, 0x00, 0x00]);
        fs::write(&prof_p, &fake_cms).unwrap();

        let rep = run_entitlements_sanitize(&EntitlementsSanitizeConfig {
            input: in_p,
            output: out_p.clone(),
            mode: "profile".to_string(),
            bundle_id: "io.element.elementx".to_string(),
            team_id: String::new(),
            profile: Some(prof_p),
            preserve_raw: false,
        })
        .unwrap();

        assert!(rep.ok);
        assert_eq!(rep.team_id, "ABCD123456");
        assert_eq!(rep.application_groups, vec!["group.io.element.elementx"]);
        assert_eq!(
            rep.keychain_access_groups,
            vec!["ABCD123456.io.element.elementx"]
        );
        assert!(rep
            .stripped_keys
            .contains(&"com.apple.developer.applesignin".to_string()));
        let out_txt = fs::read_to_string(&out_p).unwrap();
        assert!(out_txt.contains("ABCD123456.io.element.elementx"));
        assert!(!out_txt.contains("group.unauthorized.other"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn profile_mode_wildcard_and_aps_environment_override() {
        let tmp = make_tmp("wildcard_merge");
        let in_p = tmp.join("App.entitlements");
        let prof_p = tmp.join("embedded.mobileprovision");
        let out_p = tmp.join("merged.entitlements");

        fs::write(
            &in_p,
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>aps-environment</key><string>development</string>
  <key>com.apple.developer.associated-domains</key>
  <array>
    <string>applinks:auth.8526.nl</string>
    <string>*</string>
  </array>
  <key>get-task-allow</key><true/>
</dict></plist>"#,
        )
        .unwrap();

        // Fake CMS wrapper containing embedded XML plist with `aps-environment=production`, `get-task-allow=false`, and wildcard `*` associated-domains
        let mut cms = b"\x30\x82\x01\x00CMS_HEADER".to_vec();
        cms.extend_from_slice(
            br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>ApplicationIdentifierPrefix</key><array><string>ABCDE12345</string></array>
  <key>Entitlements</key><dict>
    <key>application-identifier</key><string>ABCDE12345.*</string>
    <key>com.apple.developer.team-identifier</key><string>ABCDE12345</string>
    <key>aps-environment</key><string>production</string>
    <key>com.apple.developer.associated-domains</key><string>*</string>
    <key>get-task-allow</key><false/>
  </dict>
</dict></plist>"#,
        );
        cms.extend_from_slice(b"CMS_TRAILER");
        fs::write(&prof_p, &cms).unwrap();

        let rep = run_entitlements_sanitize(&EntitlementsSanitizeConfig {
            input: in_p,
            output: out_p.clone(),
            mode: "profile".to_string(),
            profile: Some(prof_p),
            bundle_id: "nl.8526.demo".to_string(),
            team_id: String::new(),
            preserve_raw: false,
        })
        .unwrap();
        assert!(rep.ok);
        let merged_xml = fs::read_to_string(&out_p).unwrap();
        let parsed = parse_xml_plist(&merged_xml).unwrap();
        assert_eq!(
            parsed.dict_get("application-identifier").and_then(|v| v.as_str()),
            Some("ABCDE12345.nl.8526.demo")
        );
        // Profile concrete `production` & `false` override local `development` & `true`!
        assert_eq!(
            parsed.dict_get("aps-environment").and_then(|v| v.as_str()),
            Some("production")
        );
        assert_eq!(parsed.dict_get("get-task-allow"), Some(&PlistVal::Bool(false)));
        // Wildcard `*` in profile preserves concrete `applinks:auth.8526.nl` while stripping bare `*`!
        assert_eq!(
            parsed
                .dict_get("com.apple.developer.associated-domains")
                .map(PlistVal::as_array_strings),
            Some(vec!["applinks:auth.8526.nl".to_string()])
        );
        let _ = fs::remove_dir_all(&tmp);
    }
}
