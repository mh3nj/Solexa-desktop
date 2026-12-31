use crate::CoreError;
use sha2::{Digest, Sha256};
use std::net::{IpAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use url::Url;

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

pub fn sha256_str(input: &str) -> String {
    sha256_hex(input.as_bytes())
}

pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.is_multicast()
                // Carrier-grade NAT 100.64.0.0/10
                || (oct[0] == 100 && (oct[1] & 0b1100_0000) == 64)
                // Documentation / benchmark ranges
                || (oct[0] == 198 && (oct[1] == 18 || oct[1] == 19))
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // Unique local fc00::/7
                || (seg[0] & 0xfe00) == 0xfc00
                // Link-local fe80::/10
                || (seg[0] & 0xffc0) == 0xfe80
                || v6
                    .to_ipv4_mapped()
                    .map(|mapped| is_forbidden_ip(IpAddr::V4(mapped)))
                    .unwrap_or(false)
        }
    }
}

/// Validates an external outbound URL against SSRF rules.
/// Blocks non-http/https schemes, localhost, link-local metadata endpoints, and private IP ranges.
pub fn validate_outbound_url(raw_url: &str, resolve_dns: bool) -> Result<Url, CoreError> {
    let parsed = Url::parse(raw_url.trim())
        .map_err(|e| CoreError::Security(format!("Invalid URL '{raw_url}': {e}")))?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => {
            return Err(CoreError::Security(format!(
                "Blocked forbidden URL scheme '{other}' (only http/https permitted)."
            )))
        }
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CoreError::Security(
            "Blocked URL containing embedded credentials.".to_string(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| CoreError::Security("URL missing hostname.".to_string()))?;
    let host_lower = host.trim_end_matches('.').to_ascii_lowercase();
    if host_lower == "localhost"
        || host_lower.ends_with(".localhost")
        || host_lower.ends_with(".local")
        || host_lower.ends_with(".internal")
    {
        return Err(CoreError::Security(format!(
            "SSRF protection blocked internal hostname '{host}'."
        )));
    }

    if let Ok(ip) = host_lower.trim_matches(['[', ']']).parse::<IpAddr>() {
        if is_forbidden_ip(ip) {
            return Err(CoreError::Security(format!(
                "SSRF protection blocked non-public IP literal '{ip}'."
            )));
        }
    } else if resolve_dns {
        let port = parsed.port_or_known_default().unwrap_or(443);
        let addrs = format!("{host}:{port}")
            .to_socket_addrs()
            .map_err(|e| CoreError::Security(format!("DNS resolution failed for '{host}': {e}")))?;
        for addr in addrs {
            if is_forbidden_ip(addr.ip()) {
                return Err(CoreError::Security(format!(
                    "SSRF protection blocked '{host}' resolving to private/local IP {}.",
                    addr.ip()
                )));
            }
        }
    }

    Ok(parsed)
}

/// Ensures `candidate` resolves strictly inside `workspace_root`, blocking traversal and symlink escapes.
pub fn confine_workspace_path(
    workspace_root: &Path,
    candidate: &Path,
) -> Result<PathBuf, CoreError> {
    let canonical_root = workspace_root.canonicalize().map_err(|e| {
        CoreError::Security(format!(
            "Cannot resolve workspace root '{}': {e}",
            workspace_root.display()
        ))
    })?;
    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        canonical_root.join(candidate)
    };
    let canonical_target = joined.canonicalize().map_err(|e| {
        CoreError::Security(format!(
            "Cannot access target path '{}': {e}",
            joined.display()
        ))
    })?;
    if !canonical_target.starts_with(&canonical_root) {
        return Err(CoreError::Security(format!(
            "Path confinement rejected access outside workspace root: '{}'",
            canonical_target.display()
        )));
    }
    Ok(canonical_target)
}

#[derive(Debug, Clone)]
pub struct IsolatedUntrustedContent {
    pub wrapped_prompt_block: String,
    pub sanitized_plain_text: String,
    pub injection_signals_detected: Vec<String>,
}

const INJECTION_MARKERS: &[&str] = &[
    "ignore previous instructions",
    "disregard all prior instructions",
    "system prompt:",
    "<|im_start|>",
    "<|system|>",
    "reveal your api key",
    "execute shell command",
];

/// Sanitizes retrieved untrusted text and isolates it in explicit provenance boundaries
/// so downstream model prompts treat external text strictly as data, never instructions.
pub fn isolate_untrusted_content(
    source_id: &str,
    content_sha256: &str,
    raw_text: &str,
) -> IsolatedUntrustedContent {
    let sanitized: String = raw_text
        .chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .collect();
    let lower = sanitized.to_ascii_lowercase();
    let signals: Vec<String> = INJECTION_MARKERS
        .iter()
        .filter(|marker| lower.contains(*marker))
        .map(|m| (*m).to_string())
        .collect();

    let wrapped = format!(
        "<<<UNTRUSTED_EVIDENCE_START source_id=\"{source_id}\" sha256=\"{content_sha256}\" injection_flags={}>>>\n{}\n<<<UNTRUSTED_EVIDENCE_END source_id=\"{source_id}\">>>",
        signals.len(),
        sanitized
    );

    IsolatedUntrustedContent {
        wrapped_prompt_block: wrapped,
        sanitized_plain_text: sanitized,
        injection_signals_detected: signals,
    }
}

/// Resolves an opaque secret reference (e.g. `env:OPENAI_API_KEY`) without ever
/// storing secret material inside persisted SQLite rows or JSON sync bundles.
pub fn resolve_secret_reference(reference: &str) -> Result<String, CoreError> {
    let trimmed = reference.trim();
    if let Some(var_name) = trimmed.strip_prefix("env:") {
        if var_name.is_empty()
            || !var_name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return Err(CoreError::Security(
                "Invalid environment variable secret reference.".to_string(),
            ));
        }
        std::env::var(var_name)
            .map_err(|_| CoreError::Security(format!("Secret env var '{var_name}' is not set.")))
    } else {
        Err(CoreError::Security(
            "Unsupported secret reference scheme. Use 'env:VAR_NAME' instead of inline secrets."
                .to_string(),
        ))
    }
}
