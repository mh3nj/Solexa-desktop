use crate::models::{EvidenceSource, PolicyAction, SourceOriginType, SourcePolicyRule};
use crate::policy::evaluate_source_against_policies;
use crate::security::{
    confine_workspace_path, isolate_untrusted_content, sha256_hex, validate_outbound_url,
};
use crate::CoreError;
use chrono::Utc;
use std::io::Read;
use std::path::Path;
use std::time::Duration;

const MAX_REMOTE_BYTES: usize = 2 * 1024 * 1024;
const MAX_LOCAL_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct AcquiredArtifact {
    pub title: String,
    pub origin_type: SourceOriginType,
    pub locator: String,
    pub publisher: String,
    pub domain: String,
    pub raw_text: String,
    pub isolated_prompt_block: String,
    pub content_sha256: String,
    pub policy_status: PolicyAction,
    pub injection_flags: Vec<String>,
}

pub trait ResearchProvider: Send + Sync {
    fn id(&self) -> &'static str;
    fn acquire(
        &self,
        target: &str,
        workspace_root: &Path,
        policy_rules: &[SourcePolicyRule],
    ) -> Result<AcquiredArtifact, CoreError>;
}

pub struct LocalFileResearchProvider;

impl ResearchProvider for LocalFileResearchProvider {
    fn id(&self) -> &'static str {
        "local-file-ingestor"
    }

    fn acquire(
        &self,
        target: &str,
        workspace_root: &Path,
        policy_rules: &[SourcePolicyRule],
    ) -> Result<AcquiredArtifact, CoreError> {
        let confined = confine_workspace_path(workspace_root, Path::new(target))?;
        let meta = std::fs::metadata(&confined)?;
        if meta.len() as usize > MAX_LOCAL_BYTES {
            return Err(CoreError::Validation(format!(
                "Local document exceeds {} MB limit.",
                MAX_LOCAL_BYTES / (1024 * 1024)
            )));
        }
        let bytes = std::fs::read(&confined)?;
        let digest = sha256_hex(&bytes);
        let raw_text = extract_text_from_bytes(&confined, &bytes)?;
        let title = confined
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("local-document")
            .to_string();
        let policy = evaluate_source_against_policies(&confined.to_string_lossy(), policy_rules);
        if policy.action == PolicyAction::Block {
            return Err(CoreError::Security(format!(
                "Source policy blocked local document '{}'.",
                confined.display()
            )));
        }
        let isolated = isolate_untrusted_content(&title, &digest, &raw_text);
        Ok(AcquiredArtifact {
            title,
            origin_type: if matches!(
                confined.extension().and_then(|e| e.to_str()),
                Some("csv" | "json")
            ) {
                SourceOriginType::StructuredDataset
            } else {
                SourceOriginType::LocalFile
            },
            locator: confined.to_string_lossy().to_string(),
            publisher: "Local Workspace".to_string(),
            domain: "workspace.local".to_string(),
            raw_text: isolated.sanitized_plain_text,
            isolated_prompt_block: isolated.wrapped_prompt_block,
            content_sha256: digest,
            policy_status: policy.action,
            injection_flags: isolated.injection_signals_detected,
        })
    }
}

pub struct HttpWebResearchProvider {
    pub resolve_dns: bool,
}

impl ResearchProvider for HttpWebResearchProvider {
    fn id(&self) -> &'static str {
        "policy-gated-http"
    }

    fn acquire(
        &self,
        target: &str,
        _workspace_root: &Path,
        policy_rules: &[SourcePolicyRule],
    ) -> Result<AcquiredArtifact, CoreError> {
        let parsed = validate_outbound_url(target, self.resolve_dns)?;
        let policy = evaluate_source_against_policies(parsed.as_str(), policy_rules);
        if policy.action == PolicyAction::Block {
            return Err(CoreError::Security(format!(
                "Source policy blocked domain '{}'.",
                parsed.host_str().unwrap_or_default()
            )));
        }

        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(6))
            .timeout_read(Duration::from_secs(10))
            .user_agent("SOLEXA-Investigation-Bot/0.2 (local-first)")
            .build();

        let resp = agent.get(parsed.as_str()).call().map_err(|e| {
            CoreError::Validation(format!("HTTP fetch failed for '{}': {e}", parsed.as_str()))
        })?;

        let mut buf = Vec::new();
        resp.into_reader()
            .take((MAX_REMOTE_BYTES + 1) as u64)
            .read_to_end(&mut buf)?;
        if buf.len() > MAX_REMOTE_BYTES {
            return Err(CoreError::Validation(
                "Remote response exceeded 2 MB safety limit.".to_string(),
            ));
        }

        let digest = sha256_hex(&buf);
        let raw_html = String::from_utf8_lossy(&buf).to_string();
        let (title, plain_text) = extract_html_title_and_text(&raw_html, parsed.as_str());
        let host = parsed.host_str().unwrap_or("unknown").to_string();
        let isolated = isolate_untrusted_content(&host, &digest, &plain_text);

        Ok(AcquiredArtifact {
            title,
            origin_type: SourceOriginType::WebHttp,
            locator: parsed.to_string(),
            publisher: host.clone(),
            domain: host,
            raw_text: isolated.sanitized_plain_text,
            isolated_prompt_block: isolated.wrapped_prompt_block,
            content_sha256: digest,
            policy_status: policy.action,
            injection_flags: isolated.injection_signals_detected,
        })
    }
}

pub fn artifact_to_evidence_source(
    source_id: String,
    investigation_id: Option<String>,
    artifact: &AcquiredArtifact,
) -> EvidenceSource {
    let claim = extract_primary_claim(&artifact.raw_text);
    let trust_score = match artifact.policy_status {
        PolicyAction::Allow if artifact.injection_flags.is_empty() => 84,
        PolicyAction::Allow => 62,
        PolicyAction::Flag => 42,
        PolicyAction::Block => 0,
    };
    let reliability = if !artifact.injection_flags.is_empty() {
        format!(
            "untrusted-flagged ({} prompt-injection marker(s) isolated)",
            artifact.injection_flags.len()
        )
    } else if artifact.origin_type == SourceOriginType::LocalFile
        || artifact.origin_type == SourceOriginType::StructuredDataset
    {
        "local-primary-sha256".to_string()
    } else {
        "retrieved-http-sha256".to_string()
    };

    EvidenceSource {
        id: source_id,
        investigation_id,
        title: artifact.title.clone(),
        publisher: artifact.publisher.clone(),
        domain: artifact.domain.clone(),
        origin_type: artifact.origin_type,
        locator: artifact.locator.clone(),
        content_sha256: artifact.content_sha256.clone(),
        trust_score,
        untrusted_isolated: true,
        published_at: Utc::now().date_naive().to_string(),
        retrieved_at: Utc::now().to_rfc3339(),
        language: "en".to_string(),
        relevance: if claim.len() > 24 { 90 } else { 65 },
        reliability,
        policy_status: artifact.policy_status,
        extracted_claim: claim,
    }
}

fn extract_text_from_bytes(path: &Path, bytes: &[u8]) -> Result<String, CoreError> {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "pdf" => {
            let text = extract_pdf_text(bytes);
            if text.trim().is_empty() {
                return Err(CoreError::Validation(
                    "No extractable text found in PDF. The file may be a scanned image."
                        .to_string(),
                ));
            }
            Ok(text)
        }
        "docx" => extract_docx_text(bytes),
        "csv" | "tsv" => Ok(csv_to_text(&String::from_utf8_lossy(bytes))),
        "html" | "htm" | "xml" => {
            let (_, text) =
                extract_html_title_and_text(&String::from_utf8_lossy(bytes), "document");
            Ok(text)
        }
        _ => Ok(String::from_utf8_lossy(bytes).to_string()),
    }
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

fn extract_pdf_operators(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut parts: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'(' {
            let mut depth = 1usize;
            let mut s = String::new();
            i += 1;
            while i < bytes.len() && depth > 0 {
                let c = bytes[i];
                if c == b'\\' && i + 1 < bytes.len() {
                    let n = bytes[i + 1];
                    match n {
                        b'n' | b'r' | b't' => s.push(' '),
                        b'(' => s.push('('),
                        b')' => s.push(')'),
                        b'\\' => s.push('\\'),
                        other => s.push(other as char),
                    }
                    i += 2;
                    continue;
                }
                if c == b'(' {
                    depth += 1;
                    s.push('(');
                } else if c == b')' {
                    depth -= 1;
                    if depth > 0 {
                        s.push(')');
                    }
                } else {
                    s.push(c as char);
                }
                i += 1;
            }
            let cleaned = s.split_whitespace().collect::<Vec<_>>().join(" ");
            if !cleaned.is_empty() {
                if !cur.is_empty() {
                    cur.push(' ');
                }
                cur.push_str(&cleaned);
            }
        } else if bytes[i] == b'E' && i + 1 < bytes.len() && bytes[i + 1] == b'T' {
            if !cur.is_empty() {
                parts.push(std::mem::take(&mut cur));
            }
            i += 1;
        } else {
            i += 1;
        }
    }
    if !cur.is_empty() {
        parts.push(cur);
    }
    parts.join("\n")
}

fn extract_pdf_text(bytes: &[u8]) -> String {
    use flate2::read::ZlibDecoder;
    let mut out = String::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let Some(pos) = find_subslice(&bytes[i..], b"stream") else {
            break;
        };
        let stream_kw = i + pos;
        let mut data_start = stream_kw + 6;
        if data_start < bytes.len() && bytes[data_start] == b'\r' {
            data_start += 1;
        }
        if data_start < bytes.len() && bytes[data_start] == b'\n' {
            data_start += 1;
        }
        let Some(end_rel) = find_subslice(&bytes[data_start..], b"endstream") else {
            break;
        };
        let data_end = data_start + end_rel;
        let dict_start = bytes[..stream_kw]
            .windows(2)
            .rposition(|w| w == b"<<")
            .unwrap_or(0);
        let dict = String::from_utf8_lossy(&bytes[dict_start..stream_kw]);
        if dict.contains("/FlateDecode") {
            let mut decoder = ZlibDecoder::new(&bytes[data_start..data_end]);
            let mut buf = Vec::new();
            if decoder.read_to_end(&mut buf).is_ok() {
                let chunk = extract_pdf_operators(&String::from_utf8_lossy(&buf));
                if !chunk.is_empty() {
                    out.push_str(&chunk);
                    out.push('\n');
                }
            }
        } else if !dict.contains("/Image")
            && !dict.contains("/DCTDecode")
            && !dict.contains("/JPXDecode")
        {
            let chunk =
                extract_pdf_operators(&String::from_utf8_lossy(&bytes[data_start..data_end]));
            if !chunk.is_empty() {
                out.push_str(&chunk);
                out.push('\n');
            }
        }
        i = data_end + 9;
    }
    if out.trim().is_empty() {
        out = extract_pdf_operators(&String::from_utf8_lossy(bytes));
    }
    out.trim().to_string()
}

fn extract_docx_text(bytes: &[u8]) -> Result<String, CoreError> {
    let cursor = std::io::Cursor::new(bytes);
    let mut archive = zip::ZipArchive::new(cursor)
        .map_err(|e| CoreError::Validation(format!("Invalid DOCX file: {e}")))?;
    let mut xml = String::new();
    {
        let mut file = archive
            .by_name("word/document.xml")
            .map_err(|e| CoreError::Validation(format!("DOCX has no document body: {e}")))?;
        file.read_to_string(&mut xml)?;
    }
    let with_breaks = xml
        .replace("<w:tab/>", " ")
        .replace("<w:br/>", "\n")
        .replace("</w:p>", "\n")
        .replace("</w:tr>", "\n");
    let mut out = String::new();
    let mut in_tag = false;
    for ch in with_breaks.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    let decoded = out
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&nbsp;", " ");
    let text = decoded
        .lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    if text.is_empty() {
        return Err(CoreError::Validation(
            "DOCX file contained no readable text.".to_string(),
        ));
    }
    Ok(text)
}

fn csv_to_text(text: &str) -> String {
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() <= 1 {
        return text.trim().to_string();
    }
    let split_row = |row: &str| -> Vec<String> {
        let mut cells = Vec::new();
        let mut cur = String::new();
        let mut quoted = false;
        let chars: Vec<char> = row.chars().collect();
        let mut idx = 0;
        while idx < chars.len() {
            let ch = chars[idx];
            if ch == '"' {
                if quoted && idx + 1 < chars.len() && chars[idx + 1] == '"' {
                    cur.push('"');
                    idx += 1;
                } else {
                    quoted = !quoted;
                }
            } else if (ch == ',' || ch == '\t' || ch == ';') && !quoted {
                cells.push(cur.trim().to_string());
                cur.clear();
            } else {
                cur.push(ch);
            }
            idx += 1;
        }
        cells.push(cur.trim().to_string());
        cells
    };
    let headers = split_row(lines[0]);
    let mut out = Vec::new();
    for row in lines.iter().skip(1).take(500) {
        let cells = split_row(row);
        let pairs: Vec<String> = headers
            .iter()
            .enumerate()
            .filter_map(|(idx, h)| {
                let v = cells.get(idx).map(String::as_str).unwrap_or("");
                if v.is_empty() {
                    None
                } else {
                    Some(format!("{h}: {v}"))
                }
            })
            .collect();
        out.push(pairs.join(" | "));
    }
    out.join("\n")
}

pub fn extract_html_title_and_text(html: &str, fallback_title: &str) -> (String, String) {
    let lower = html.to_ascii_lowercase();
    let title = if let (Some(s), Some(e)) = (lower.find("<title>"), lower.find("</title>")) {
        if e > s + 7 {
            html[s + 7..e].trim().to_string()
        } else {
            fallback_title.to_string()
        }
    } else {
        fallback_title.to_string()
    };

    let mut out = String::with_capacity(html.len().min(64_000));
    let mut in_tag = false;
    for ch in html.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                out.push(' ');
            }
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    let normalized = out.split_whitespace().collect::<Vec<_>>().join(" ");
    (title, normalized)
}

pub fn extract_primary_claim(text: &str) -> String {
    let clean = text.split_whitespace().collect::<Vec<_>>().join(" ");
    for sentence in clean.split(['.', '!', '?']) {
        let s = sentence.trim();
        if s.len() >= 28 {
            return format!("{}.", &s[..s.len().min(220)]);
        }
    }
    if clean.is_empty() {
        "Document contained no extractable textual claims.".to_string()
    } else {
        clean[..clean.len().min(220)].to_string()
    }
}
