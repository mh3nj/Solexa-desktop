use crate::models::AiSearchConfig;
use serde_json::{json, Value};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct SearchHit {
    pub title: String,
    pub url: String,
    pub snippet: String,
}

fn url_encode(input: &str) -> String {
    let mut out = String::new();
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(8))
        .timeout(Duration::from_secs(25))
        .user_agent("SOLEXA-Investigation-Bot/0.2 (local-first)")
        .build()
}

fn http_error(err: ureq::Error) -> String {
    match err {
        ureq::Error::Status(code, resp) => {
            let body = resp.into_string().unwrap_or_default();
            if body.is_empty() {
                format!("HTTP {code}")
            } else {
                format!("HTTP {code}: {}", &body[..body.len().min(200)])
            }
        }
        ureq::Error::Transport(t) => t.to_string(),
    }
}

pub fn safe_relative_path(input: &str) -> Result<PathBuf, String> {
    let raw = input.trim().replace('\\', "/");
    if raw.is_empty() {
        return Err("Path is empty.".to_string());
    }
    if raw.starts_with('/') || raw.contains(':') || raw.contains('\0') {
        return Err("Path must be relative to the selected folder.".to_string());
    }
    let mut out = PathBuf::new();
    for part in raw.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err("Path cannot leave the selected folder.".to_string());
        }
        out.push(part);
    }
    if out.as_os_str().is_empty() {
        return Err("Path is empty.".to_string());
    }
    Ok(out)
}

fn checked_root(root: &Path) -> Result<PathBuf, String> {
    if !root.is_dir() {
        return Err("Selected workspace folder does not exist or is not a folder.".to_string());
    }
    root.canonicalize()
        .map_err(|e| format!("Selected workspace folder is not accessible: {e}"))
}

pub fn write_file_in_root(root: &Path, relative: &str, content: &str) -> Result<PathBuf, String> {
    let root_canon = checked_root(root)?;
    let rel = safe_relative_path(relative)?;
    let target = root_canon.join(&rel);
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("Could not create folder: {e}"))?;
        let parent_canon = parent
            .canonicalize()
            .map_err(|e| format!("Could not resolve target folder: {e}"))?;
        if !parent_canon.starts_with(&root_canon) {
            return Err("Path cannot leave the selected folder.".to_string());
        }
    }
    if target.exists() {
        let target_canon = target
            .canonicalize()
            .map_err(|e| format!("Could not resolve target file: {e}"))?;
        if !target_canon.starts_with(&root_canon) {
            return Err("Path cannot leave the selected folder.".to_string());
        }
    }
    std::fs::write(&target, content).map_err(|e| format!("Could not write file: {e}"))?;
    Ok(target)
}

pub fn edit_file_in_root(
    root: &Path,
    relative: &str,
    old_text: &str,
    new_text: &str,
) -> Result<PathBuf, String> {
    let root_canon = checked_root(root)?;
    if old_text.is_empty() {
        return Err("old_text is empty.".to_string());
    }
    let rel = safe_relative_path(relative)?;
    let target = root_canon.join(&rel);
    if !target.is_file() {
        return Err("File does not exist inside the selected folder.".to_string());
    }
    let target_canon = target
        .canonicalize()
        .map_err(|e| format!("Could not resolve target file: {e}"))?;
    if !target_canon.starts_with(&root_canon) {
        return Err("Path cannot leave the selected folder.".to_string());
    }
    let current =
        std::fs::read_to_string(&target_canon).map_err(|e| format!("Could not read file: {e}"))?;
    if !current.contains(old_text) {
        return Err("old_text was not found in the file.".to_string());
    }
    let next = current.replace(old_text, new_text);
    std::fs::write(&target_canon, next).map_err(|e| format!("Could not write file: {e}"))?;
    Ok(target_canon)
}

fn first_str(obj: &Value, keys: &[&str]) -> String {
    for key in keys {
        if let Some(s) = obj.get(*key).and_then(Value::as_str) {
            if !s.trim().is_empty() {
                return s.to_string();
            }
        }
    }
    String::new()
}

pub fn run_web_search(config: &AiSearchConfig, query: &str) -> Result<Vec<SearchHit>, String> {
    let q = query.trim();
    if q.is_empty() {
        return Err("Search query is empty.".to_string());
    }
    if q.len() > 400 {
        return Err("Search query is too long.".to_string());
    }
    let provider = config.provider.trim().to_ascii_lowercase();
    let key = config.api_key.trim();
    let client = agent();

    match provider.as_str() {
        "" | "none" => {
            Err("Web search is not configured. Set a search provider in AI settings.".to_string())
        }
        "searxng" => {
            let base = if config.local_url.trim().is_empty() {
                "http://127.0.0.1:8080".to_string()
            } else {
                config.local_url.trim().trim_end_matches('/').to_string()
            };
            if !base.starts_with("http://") && !base.starts_with("https://") {
                return Err("Local search URL must start with http.".to_string());
            }
            let url = format!("{base}/search?q={}&format=json", url_encode(q));
            let value: Value = client
                .get(&url)
                .call()
                .map_err(http_error)?
                .into_json()
                .map_err(|e| format!("Invalid JSON from search server: {e}"))?;
            let results = value
                .get("results")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            Ok(results
                .iter()
                .take(5)
                .map(|item| SearchHit {
                    title: first_str(item, &["title", "name"]),
                    url: first_str(item, &["url", "link"]),
                    snippet: first_str(item, &["content", "snippet", "description"]),
                })
                .collect())
        }
        "tavily" => {
            if key.is_empty() {
                return Err("Search API key is missing.".to_string());
            }
            let value: Value = client
                .post("https://api.tavily.com/search")
                .set("Authorization", &format!("Bearer {key}"))
                .set("Content-Type", "application/json")
                .send_json(json!({"api_key": key, "query": q, "max_results": 5}))
                .map_err(http_error)?
                .into_json()
                .map_err(|e| format!("Invalid JSON from search server: {e}"))?;
            let results = value
                .get("results")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            Ok(results
                .iter()
                .take(5)
                .map(|item| SearchHit {
                    title: first_str(item, &["title"]),
                    url: first_str(item, &["url"]),
                    snippet: first_str(item, &["content", "snippet"]),
                })
                .collect())
        }
        "brave" => {
            if key.is_empty() {
                return Err("Search API key is missing.".to_string());
            }
            let url = format!(
                "https://api.search.brave.com/res/v1/web/search?q={}&count=5",
                url_encode(q)
            );
            let value: Value = client
                .get(&url)
                .set("Accept", "application/json")
                .set("X-Subscription-Token", key)
                .call()
                .map_err(http_error)?
                .into_json()
                .map_err(|e| format!("Invalid JSON from search server: {e}"))?;
            let results = value
                .pointer("/web/results")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            Ok(results
                .iter()
                .take(5)
                .map(|item| SearchHit {
                    title: first_str(item, &["title"]),
                    url: first_str(item, &["url"]),
                    snippet: first_str(item, &["description", "snippet"]),
                })
                .collect())
        }
        "serper" => {
            if key.is_empty() {
                return Err("Search API key is missing.".to_string());
            }
            let value: Value = client
                .post("https://google.serper.dev/search")
                .set("X-API-KEY", key)
                .set("Content-Type", "application/json")
                .send_json(json!({"q": q, "num": 5}))
                .map_err(http_error)?
                .into_json()
                .map_err(|e| format!("Invalid JSON from search server: {e}"))?;
            let results = value
                .get("organic")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            Ok(results
                .iter()
                .take(5)
                .map(|item| SearchHit {
                    title: first_str(item, &["title"]),
                    url: first_str(item, &["link", "url"]),
                    snippet: first_str(item, &["snippet", "description"]),
                })
                .collect())
        }
        other => Err(format!("Unknown search provider: {other}")),
    }
}

pub fn format_search_results(results: &[SearchHit]) -> String {
    if results.is_empty() {
        return "No search results found.".to_string();
    }
    results
        .iter()
        .enumerate()
        .map(|(i, hit)| {
            let title = if hit.title.is_empty() {
                "(no title)"
            } else {
                hit.title.as_str()
            };
            format!("{}. {title}\n{}\n{}", i + 1, hit.url, hit.snippet)
        })
        .collect::<Vec<_>>()
        .join("\n\n")
}

#[allow(dead_code)]
fn _read_all_silence(mut r: impl Read) {
    let mut buf = Vec::new();
    let _ = r.read_to_end(&mut buf);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;

    fn temp_root(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "solexa_ai_tools_{}_{}_{}",
            tag,
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn relative_path_guard_blocks_escape_and_absolute_paths() {
        assert!(safe_relative_path("notes/plan.md").is_ok());
        assert!(safe_relative_path("../outside.txt").is_err());
        assert!(safe_relative_path("notes/../../outside.txt").is_err());
        assert!(safe_relative_path("/etc/passwd").is_err());
        assert!(safe_relative_path("C:\\Windows\\win.ini").is_err());
        assert!(safe_relative_path("   ").is_err());
    }

    #[test]
    fn write_and_edit_only_touch_the_selected_folder() {
        let root = temp_root("write_edit");
        let written =
            write_file_in_root(&root, "notes/report.md", "alpha 18 hours").expect("write");
        assert!(written.starts_with(root.canonicalize().unwrap()));
        assert_eq!(std::fs::read_to_string(&written).unwrap(), "alpha 18 hours");
        edit_file_in_root(&root, "notes/report.md", "18 hours", "19 hours").expect("edit");
        assert_eq!(std::fs::read_to_string(&written).unwrap(), "alpha 19 hours");
        assert!(edit_file_in_root(&root, "notes/report.md", "missing", "x").is_err());
        assert!(write_file_in_root(&root, "../escape.txt", "bad").is_err());
        assert!(!root.parent().unwrap().join("escape.txt").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn local_searxng_search_parses_results_from_a_live_http_server() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            let body = r#"{"results":[{"title":"NIST battery note","url":"https://nist.gov/a","content":"Runtime 18 hours"},{"title":"Lab note","url":"https://lab.example/b","content":"Runtime 9 hours"}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        });
        let cfg = AiSearchConfig {
            provider: "searxng".to_string(),
            api_key: String::new(),
            local_url: format!("http://{addr}"),
        };
        let hits = run_web_search(&cfg, "battery runtime").expect("search");
        server.join().unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].title, "NIST battery note");
        assert!(format_search_results(&hits).contains("https://lab.example/b"));

        let none = AiSearchConfig::default();
        assert!(run_web_search(&none, "x").is_err());
    }
}
