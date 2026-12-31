use crate::models::{
    AiAgentResponse, AiChatResponse, AiProviderConfig, AiSearchConfig, AiToolEvent, ProviderProbe,
};
use serde_json::{json, Value};
use std::time::Duration;

fn trim_slash(url: &str) -> String {
    url.trim().trim_end_matches('/').to_string()
}

fn is_azure(endpoint: &str) -> bool {
    endpoint.to_ascii_lowercase().contains(".openai.azure.com")
}

fn auth_headers(config: &AiProviderConfig, agent: &ureq::Agent, url: &str) -> ureq::Request {
    let mut req = agent.get(url);
    let key = config.api_key.trim();
    match config.format.as_str() {
        "anthropic" => {
            if !key.is_empty() {
                req = req.set("x-api-key", key);
            }
            req = req.set("anthropic-version", "2023-06-01");
        }
        "openai" if is_azure(&config.endpoint) => {
            if !key.is_empty() {
                req = req.set("api-key", key);
            }
        }
        "gemini" => {}
        _ => {
            if !key.is_empty() {
                req = req.set("Authorization", &format!("Bearer {key}"));
            }
        }
    }
    req
}

fn post_auth_headers(config: &AiProviderConfig, agent: &ureq::Agent, url: &str) -> ureq::Request {
    let mut req = agent.post(url).set("Content-Type", "application/json");
    let key = config.api_key.trim();
    match config.format.as_str() {
        "anthropic" => {
            if !key.is_empty() {
                req = req.set("x-api-key", key);
            }
            req = req.set("anthropic-version", "2023-06-01");
        }
        "openai" if is_azure(&config.endpoint) => {
            if !key.is_empty() {
                req = req.set("api-key", key);
            }
        }
        "gemini" => {}
        _ => {
            if !key.is_empty() {
                req = req.set("Authorization", &format!("Bearer {key}"));
            }
        }
    }
    req
}

fn error_text(err: ureq::Error) -> String {
    match err {
        ureq::Error::Status(code, resp) => {
            let body = resp.into_string().unwrap_or_default();
            if let Ok(v) = serde_json::from_str::<Value>(&body) {
                let msg = v
                    .pointer("/error/message")
                    .and_then(Value::as_str)
                    .or_else(|| v.get("error").and_then(Value::as_str))
                    .or_else(|| v.get("message").and_then(Value::as_str));
                if let Some(m) = msg {
                    return format!("HTTP {code}: {m}");
                }
            }
            if body.is_empty() {
                format!("HTTP {code}")
            } else {
                format!("HTTP {code}: {}", &body[..body.len().min(200)])
            }
        }
        ureq::Error::Transport(t) => t.to_string(),
    }
}

pub fn probe_provider(config: &AiProviderConfig) -> ProviderProbe {
    let base = trim_slash(&config.endpoint);
    if base.is_empty() {
        return ProviderProbe {
            ok: false,
            models: Vec::new(),
            message: "Endpoint is empty.".to_string(),
        };
    }
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(6))
        .timeout(Duration::from_secs(15))
        .user_agent("SOLEXA-Investigation-Bot/0.2 (local-first)")
        .build();

    let url = match config.format.as_str() {
        "ollama" => format!("{base}/api/tags"),
        "gemini" => format!(
            "{base}/models?key={}",
            urlencoding_simple(config.api_key.trim())
        ),
        "openai" if is_azure(&base) && !base.contains("api-version=") => {
            format!("{base}?api-version=2024-06-01")
        }
        _ => format!("{base}/models"),
    };

    let res = if config.format == "gemini" {
        agent.get(&url).call()
    } else {
        auth_headers(config, &agent, &url).call()
    };

    match res {
        Ok(resp) => match resp.into_json::<Value>() {
            Ok(v) => {
                let mut models = Vec::new();
                if let Some(arr) = v.get("models").and_then(Value::as_array) {
                    for m in arr {
                        if let Some(name) = m.get("name").and_then(Value::as_str) {
                            models.push(name.trim_start_matches("models/").to_string());
                        } else if let Some(id) = m.get("id").and_then(Value::as_str) {
                            models.push(id.to_string());
                        }
                    }
                }
                if let Some(arr) = v.get("data").and_then(Value::as_array) {
                    for m in arr {
                        if let Some(id) = m.get("id").and_then(Value::as_str) {
                            models.push(id.to_string());
                        }
                    }
                }
                ProviderProbe {
                    ok: true,
                    message: "Endpoint answered.".to_string(),
                    models,
                }
            }
            Err(_) => ProviderProbe {
                ok: true,
                models: Vec::new(),
                message: "Endpoint reachable.".to_string(),
            },
        },
        Err(e) => ProviderProbe {
            ok: false,
            models: Vec::new(),
            message: error_text(e),
        },
    }
}

fn urlencoding_simple(input: &str) -> String {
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

fn extract_openai_text(v: &Value) -> String {
    let content = v.pointer("/choices/0/message/content");
    match content {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(parts)) => parts
            .iter()
            .filter_map(|p| p.get("text").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join(""),
        _ => String::new(),
    }
}

pub fn run_provider_chat(config: &AiProviderConfig, prompt: &str, system: &str) -> AiChatResponse {
    let base = trim_slash(&config.endpoint);
    let model = config.model.trim();
    if base.is_empty() {
        return AiChatResponse {
            ok: false,
            text: String::new(),
            error: Some("Endpoint is empty.".to_string()),
        };
    }
    if model.is_empty() {
        return AiChatResponse {
            ok: false,
            text: String::new(),
            error: Some("Model is empty.".to_string()),
        };
    }
    if prompt.trim().is_empty() {
        return AiChatResponse {
            ok: false,
            text: String::new(),
            error: Some("Prompt is empty.".to_string()),
        };
    }

    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(10))
        .timeout(Duration::from_secs(180))
        .user_agent("SOLEXA-Investigation-Bot/0.2 (local-first)")
        .build();

    let (url, body) = match config.format.as_str() {
        "ollama" => (
            format!("{base}/api/chat"),
            json!({
                "model": model,
                "stream": false,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": prompt}
                ]
            }),
        ),
        "anthropic" => (
            format!("{base}/messages"),
            json!({
                "model": model,
                "max_tokens": 1024,
                "system": system,
                "messages": [{"role": "user", "content": prompt}]
            }),
        ),
        "gemini" => {
            let key = urlencoding_simple(config.api_key.trim());
            (
                format!(
                    "{base}/models/{}:generateContent?key={key}",
                    urlencoding_simple(model)
                ),
                json!({
                    "systemInstruction": {"parts": [{"text": system}]},
                    "contents": [{"role": "user", "parts": [{"text": prompt}]}]
                }),
            )
        }
        "cohere" => (
            format!("{base}/chat"),
            json!({
                "model": model,
                "messages": [{"role": "user", "content": prompt}]
            }),
        ),
        _ => {
            let url = if is_azure(&base) {
                if base.contains("api-version=") {
                    format!("{base}/chat/completions")
                } else {
                    format!("{base}/chat/completions?api-version=2024-06-01")
                }
            } else {
                format!("{base}/chat/completions")
            };
            (
                url,
                json!({
                    "model": model,
                    "temperature": 0.2,
                    "stream": false,
                    "messages": [
                        {"role": "system", "content": system},
                        {"role": "user", "content": prompt}
                    ]
                }),
            )
        }
    };

    let response = post_auth_headers(config, &agent, &url).send_json(body);
    match response {
        Ok(resp) => match resp.into_json::<Value>() {
            Ok(v) => {
                let text = match config.format.as_str() {
                    "ollama" => v
                        .pointer("/message/content")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    "anthropic" => v
                        .get("content")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|c| c.get("text").and_then(Value::as_str))
                                .collect::<Vec<_>>()
                                .join("\n")
                        })
                        .unwrap_or_default(),
                    "gemini" => v
                        .pointer("/candidates/0/content/parts")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|p| p.get("text").and_then(Value::as_str))
                                .collect::<Vec<_>>()
                                .join("")
                        })
                        .unwrap_or_default(),
                    "cohere" => v
                        .pointer("/message/content")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|c| c.get("text").and_then(Value::as_str))
                                .collect::<Vec<_>>()
                                .join("")
                        })
                        .or_else(|| v.get("text").and_then(Value::as_str).map(str::to_string))
                        .unwrap_or_default(),
                    _ => extract_openai_text(&v),
                };
                AiChatResponse {
                    ok: true,
                    text,
                    error: None,
                }
            }
            Err(e) => AiChatResponse {
                ok: false,
                text: String::new(),
                error: Some(format!("Invalid JSON response: {e}")),
            },
        },
        Err(e) => AiChatResponse {
            ok: false,
            text: String::new(),
            error: Some(error_text(e)),
        },
    }
}

const AGENT_SYSTEM_PROMPT: &str = "You are a careful research assistant. You can call tools when useful: web_search to verify facts and find sources, write_file and edit_file to save or change notes in the workspace folder the user picked. File paths must be relative to that folder. Never invent facts or URLs. Be concise and answer in the user's language.";

#[derive(Clone)]
struct AgentToolCall {
    id: String,
    name: String,
    args: Value,
}

#[derive(Clone)]
enum AgentTurn {
    User(String),
    Assistant {
        text: String,
        calls: Vec<AgentToolCall>,
    },
    Tool {
        id: String,
        name: String,
        content: String,
    },
}

fn agent_tool_list(search_on: bool, files_on: bool) -> Vec<Value> {
    let mut tools: Vec<Value> = Vec::new();
    if search_on {
        tools.push(json!({
            "type": "function",
            "function": {
                "name": "web_search",
                "description": "Search the web and return the top results with titles, URLs and short snippets. Use this to verify facts or find current sources.",
                "parameters": {
                    "type": "object",
                    "properties": {"query": {"type": "string", "description": "Search query."}},
                    "required": ["query"]
                }
            }
        }));
    }
    if files_on {
        tools.push(json!({
            "type": "function",
            "function": {
                "name": "write_file",
                "description": "Create or replace a text file inside the workspace folder the user selected. The path must be relative to that folder.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string", "description": "Relative file path inside the workspace folder."},
                        "content": {"type": "string", "description": "Full text content of the file."}
                    },
                    "required": ["path", "content"]
                }
            }
        }));
        tools.push(json!({
            "type": "function",
            "function": {
                "name": "edit_file",
                "description": "Edit an existing text file inside the workspace folder the user selected by replacing old_text with new_text. The path must be relative to that folder.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string", "description": "Relative file path inside the workspace folder."},
                        "old_text": {"type": "string", "description": "Exact text to replace."},
                        "new_text": {"type": "string", "description": "Replacement text."}
                    },
                    "required": ["path", "old_text", "new_text"]
                }
            }
        }));
    }
    tools
}

fn parse_tool_args(value: Option<&Value>) -> Value {
    match value {
        Some(Value::String(s)) => serde_json::from_str::<Value>(s).unwrap_or_else(|_| json!({})),
        Some(other) => other.clone(),
        None => json!({}),
    }
}

fn build_agent_body(
    config: &AiProviderConfig,
    model: &str,
    system: &str,
    turns: &[AgentTurn],
    tool_list: &[Value],
) -> Value {
    match config.format.as_str() {
        "ollama" => {
            let mut messages = vec![json!({"role": "system", "content": system})];
            for turn in turns {
                match turn {
                    AgentTurn::User(text) => {
                        messages.push(json!({"role": "user", "content": text}))
                    }
                    AgentTurn::Assistant { text, calls } => {
                        let tc: Vec<Value> = calls
                            .iter()
                            .map(|c| json!({"function": {"name": c.name, "arguments": c.args}}))
                            .collect();
                        messages
                            .push(json!({"role": "assistant", "content": text, "tool_calls": tc}));
                    }
                    AgentTurn::Tool { name, content, .. } => messages
                        .push(json!({"role": "tool", "content": content, "tool_name": name})),
                }
            }
            let mut body = json!({"model": model, "stream": false, "messages": messages});
            if !tool_list.is_empty() {
                body["tools"] = json!(tool_list);
            }
            body
        }
        "anthropic" => {
            let mut messages: Vec<Value> = Vec::new();
            for turn in turns {
                match turn {
                    AgentTurn::User(text) => messages
                        .push(json!({"role": "user", "content": [{"type": "text", "text": text}]})),
                    AgentTurn::Assistant { text, calls } => {
                        let mut blocks: Vec<Value> = Vec::new();
                        if !text.is_empty() {
                            blocks.push(json!({"type": "text", "text": text}));
                        }
                        for call in calls {
                            blocks.push(json!({"type": "tool_use", "id": call.id, "name": call.name, "input": call.args}));
                        }
                        messages.push(json!({"role": "assistant", "content": blocks}));
                    }
                    AgentTurn::Tool { id, content, .. } => {
                        let block =
                            json!({"type": "tool_result", "tool_use_id": id, "content": content});
                        let merge = messages
                            .last()
                            .and_then(|m| m.get("role"))
                            .and_then(Value::as_str)
                            == Some("user");
                        if merge {
                            if let Some(last) = messages.last_mut() {
                                if let Some(arr) =
                                    last.get_mut("content").and_then(Value::as_array_mut)
                                {
                                    arr.push(block);
                                }
                            }
                        } else {
                            messages.push(json!({"role": "user", "content": [block]}));
                        }
                    }
                }
            }
            let mut body =
                json!({"model": model, "max_tokens": 2048, "system": system, "messages": messages});
            if !tool_list.is_empty() {
                let mapped: Vec<Value> = tool_list
                    .iter()
                    .map(|t| {
                        let f = &t["function"];
                        json!({"name": f["name"], "description": f["description"], "input_schema": f["parameters"]})
                    })
                    .collect();
                body["tools"] = json!(mapped);
            }
            body
        }
        "gemini" => {
            let mut contents: Vec<Value> = Vec::new();
            for turn in turns {
                match turn {
                    AgentTurn::User(text) => {
                        contents.push(json!({"role": "user", "parts": [{"text": text}]}))
                    }
                    AgentTurn::Assistant { text, calls } => {
                        let mut parts: Vec<Value> = Vec::new();
                        if !text.is_empty() {
                            parts.push(json!({"text": text}));
                        }
                        for call in calls {
                            parts.push(
                                json!({"functionCall": {"name": call.name, "args": call.args}}),
                            );
                        }
                        contents.push(json!({"role": "model", "parts": parts}));
                    }
                    AgentTurn::Tool { name, content, .. } => {
                        let part = json!({"functionResponse": {"name": name, "response": {"result": content}}});
                        let merge = contents
                            .last()
                            .and_then(|m| m.get("role"))
                            .and_then(Value::as_str)
                            == Some("user");
                        if merge {
                            if let Some(last) = contents.last_mut() {
                                if let Some(arr) =
                                    last.get_mut("parts").and_then(Value::as_array_mut)
                                {
                                    arr.push(part);
                                }
                            }
                        } else {
                            contents.push(json!({"role": "user", "parts": [part]}));
                        }
                    }
                }
            }
            let mut body = json!({
                "systemInstruction": {"parts": [{"text": system}]},
                "contents": contents
            });
            if !tool_list.is_empty() {
                let decls: Vec<Value> = tool_list
                    .iter()
                    .map(|t| {
                        let f = &t["function"];
                        json!({"name": f["name"], "description": f["description"], "parameters": f["parameters"]})
                    })
                    .collect();
                body["tools"] = json!([{"functionDeclarations": decls}]);
            }
            body
        }
        _ => {
            let mut messages = vec![json!({"role": "system", "content": system})];
            for turn in turns {
                match turn {
                    AgentTurn::User(text) => {
                        messages.push(json!({"role": "user", "content": text}))
                    }
                    AgentTurn::Assistant { text, calls } => {
                        let tc: Vec<Value> = calls
                            .iter()
                            .map(|c| {
                                json!({
                                    "id": c.id,
                                    "type": "function",
                                    "function": {"name": c.name, "arguments": c.args.to_string()}
                                })
                            })
                            .collect();
                        let content = if text.is_empty() {
                            Value::Null
                        } else {
                            json!(text)
                        };
                        messages.push(
                            json!({"role": "assistant", "content": content, "tool_calls": tc}),
                        );
                    }
                    AgentTurn::Tool { id, content, .. } => messages
                        .push(json!({"role": "tool", "tool_call_id": id, "content": content})),
                }
            }
            let mut body =
                json!({"model": model, "temperature": 0.2, "stream": false, "messages": messages});
            if !tool_list.is_empty() {
                body["tools"] = json!(tool_list);
            }
            body
        }
    }
}

fn parse_agent_reply(
    config: &AiProviderConfig,
    v: &Value,
    round: usize,
) -> (String, Vec<AgentToolCall>) {
    let mut calls: Vec<AgentToolCall> = Vec::new();
    match config.format.as_str() {
        "ollama" => {
            let text = v
                .pointer("/message/content")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            if let Some(arr) = v.pointer("/message/tool_calls").and_then(Value::as_array) {
                for (i, item) in arr.iter().enumerate() {
                    let name = item
                        .pointer("/function/name")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    if name.is_empty() {
                        continue;
                    }
                    let id = item
                        .get("id")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("call_{round}_{i}"));
                    calls.push(AgentToolCall {
                        id,
                        name,
                        args: parse_tool_args(item.pointer("/function/arguments")),
                    });
                }
            }
            (text, calls)
        }
        "anthropic" => {
            let mut text_parts: Vec<String> = Vec::new();
            if let Some(arr) = v.get("content").and_then(Value::as_array) {
                for item in arr {
                    if item.get("type").and_then(Value::as_str) == Some("text") {
                        if let Some(t) = item.get("text").and_then(Value::as_str) {
                            text_parts.push(t.to_string());
                        }
                    }
                    if item.get("type").and_then(Value::as_str) == Some("tool_use") {
                        if let Some(name) = item.get("name").and_then(Value::as_str) {
                            let id = item
                                .get("id")
                                .and_then(Value::as_str)
                                .unwrap_or("call")
                                .to_string();
                            calls.push(AgentToolCall {
                                id,
                                name: name.to_string(),
                                args: parse_tool_args(item.get("input")),
                            });
                        }
                    }
                }
            }
            (text_parts.join("\n"), calls)
        }
        "gemini" => {
            let mut text_parts: Vec<String> = Vec::new();
            if let Some(parts) = v
                .pointer("/candidates/0/content/parts")
                .and_then(Value::as_array)
            {
                for (i, part) in parts.iter().enumerate() {
                    if let Some(t) = part.get("text").and_then(Value::as_str) {
                        text_parts.push(t.to_string());
                    }
                    if let Some(fc) = part.get("functionCall") {
                        if let Some(name) = fc.get("name").and_then(Value::as_str) {
                            calls.push(AgentToolCall {
                                id: format!("call_{round}_{i}"),
                                name: name.to_string(),
                                args: parse_tool_args(fc.get("args")),
                            });
                        }
                    }
                }
            }
            (text_parts.join(""), calls)
        }
        _ => {
            let text = extract_openai_text(v);
            if let Some(arr) = v
                .pointer("/choices/0/message/tool_calls")
                .and_then(Value::as_array)
            {
                for (i, item) in arr.iter().enumerate() {
                    let name = item
                        .pointer("/function/name")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    if name.is_empty() {
                        continue;
                    }
                    let id = item
                        .get("id")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("call_{round}_{i}"));
                    calls.push(AgentToolCall {
                        id,
                        name,
                        args: parse_tool_args(item.pointer("/function/arguments")),
                    });
                }
            }
            (text, calls)
        }
    }
}

fn call_agent_model(
    config: &AiProviderConfig,
    agent: &ureq::Agent,
    system: &str,
    turns: &[AgentTurn],
    round: usize,
    search_on: bool,
    files_on: bool,
) -> Result<(String, Vec<AgentToolCall>), String> {
    let base = trim_slash(&config.endpoint);
    let model = config.model.trim();
    let tool_list = agent_tool_list(search_on, files_on);
    let body = build_agent_body(config, model, system, turns, &tool_list);
    let url = match config.format.as_str() {
        "ollama" => format!("{base}/api/chat"),
        "anthropic" => format!("{base}/messages"),
        "gemini" => {
            let key = urlencoding_simple(config.api_key.trim());
            format!(
                "{base}/models/{}:generateContent?key={key}",
                urlencoding_simple(model)
            )
        }
        _ => {
            if is_azure(&base) {
                if base.contains("api-version=") {
                    format!("{base}/chat/completions")
                } else {
                    format!("{base}/chat/completions?api-version=2024-06-01")
                }
            } else {
                format!("{base}/chat/completions")
            }
        }
    };
    let response = post_auth_headers(config, agent, &url).send_json(body);
    match response {
        Ok(resp) => {
            let v: Value = resp
                .into_json()
                .map_err(|e| format!("Invalid JSON response: {e}"))?;
            Ok(parse_agent_reply(config, &v, round))
        }
        Err(e) => Err(error_text(e)),
    }
}

fn execute_agent_tool(
    round: usize,
    name: &str,
    args: &Value,
    search: &AiSearchConfig,
    root: Option<&std::path::Path>,
) -> (AiToolEvent, String) {
    let fail = |msg: String| -> (AiToolEvent, String) {
        (
            AiToolEvent {
                round,
                name: name.to_string(),
                ok: false,
                summary: msg.clone(),
            },
            format!("Error: {msg}"),
        )
    };
    match name {
        "web_search" => {
            let query = args.get("query").and_then(Value::as_str).unwrap_or("");
            match crate::ai_tools::run_web_search(search, query) {
                Ok(hits) => {
                    let short: String = query.trim().chars().take(60).collect();
                    (
                        AiToolEvent {
                            round,
                            name: name.to_string(),
                            ok: true,
                            summary: format!(
                                "{} {} for \"{short}\"",
                                hits.len(),
                                if hits.len() == 1 { "result" } else { "results" }
                            ),
                        },
                        crate::ai_tools::format_search_results(&hits),
                    )
                }
                Err(e) => fail(e),
            }
        }
        "write_file" => {
            let path = args.get("path").and_then(Value::as_str).unwrap_or("");
            let Some(root) = root else {
                return fail(
                    "No workspace folder is selected. Ask the user to pick a folder.".to_string(),
                );
            };
            let Some(content) = args.get("content").and_then(Value::as_str) else {
                return fail("content must be a string.".to_string());
            };
            match crate::ai_tools::write_file_in_root(root, path, content) {
                Ok(_) => {
                    let msg = format!("Wrote {path} ({} characters).", content.chars().count());
                    (
                        AiToolEvent {
                            round,
                            name: name.to_string(),
                            ok: true,
                            summary: format!("Wrote {path}"),
                        },
                        msg,
                    )
                }
                Err(e) => fail(e),
            }
        }
        "edit_file" => {
            let path = args.get("path").and_then(Value::as_str).unwrap_or("");
            let Some(root) = root else {
                return fail(
                    "No workspace folder is selected. Ask the user to pick a folder.".to_string(),
                );
            };
            let old_text = args.get("old_text").and_then(Value::as_str).unwrap_or("");
            let new_text = args.get("new_text").and_then(Value::as_str).unwrap_or("");
            match crate::ai_tools::edit_file_in_root(root, path, old_text, new_text) {
                Ok(_) => (
                    AiToolEvent {
                        round,
                        name: name.to_string(),
                        ok: true,
                        summary: format!("Edited {path}"),
                    },
                    format!("Edited {path}."),
                ),
                Err(e) => fail(e),
            }
        }
        other => fail(format!("Unknown tool {other}.")),
    }
}

pub fn run_ai_agent_loop(
    config: &AiProviderConfig,
    prompt: &str,
    search: &AiSearchConfig,
    workspace_root: Option<&str>,
) -> AiAgentResponse {
    let base = trim_slash(&config.endpoint);
    let model = config.model.trim();
    let error_response = |msg: String, events: Vec<AiToolEvent>| AiAgentResponse {
        ok: false,
        text: String::new(),
        events,
        error: Some(msg),
    };
    if base.is_empty() {
        return error_response("Endpoint is empty.".to_string(), Vec::new());
    }
    if model.is_empty() {
        return error_response("Model is empty.".to_string(), Vec::new());
    }
    if prompt.trim().is_empty() {
        return error_response("Prompt is empty.".to_string(), Vec::new());
    }
    if config.format == "cohere" {
        let chat = run_provider_chat(config, prompt, AGENT_SYSTEM_PROMPT);
        return AiAgentResponse {
            ok: chat.ok,
            text: chat.text,
            events: Vec::new(),
            error: chat.error,
        };
    }
    let provider = search.provider.trim().to_ascii_lowercase();
    let search_on = !provider.is_empty() && provider != "none";
    let root_path = workspace_root
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(std::path::PathBuf::from);
    let files_on = root_path.is_some();
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(10))
        .timeout(Duration::from_secs(180))
        .user_agent("SOLEXA-Investigation-Bot/0.2 (local-first)")
        .build();
    let mut turns = vec![AgentTurn::User(prompt.trim().to_string())];
    let mut events: Vec<AiToolEvent> = Vec::new();
    for round in 1..=6 {
        match call_agent_model(
            config,
            &agent,
            AGENT_SYSTEM_PROMPT,
            &turns,
            round,
            search_on,
            files_on,
        ) {
            Ok((text, calls)) => {
                if calls.is_empty() {
                    return AiAgentResponse {
                        ok: true,
                        text,
                        events,
                        error: None,
                    };
                }
                turns.push(AgentTurn::Assistant {
                    text,
                    calls: calls.clone(),
                });
                for call in calls {
                    let (event, content) = execute_agent_tool(
                        round,
                        &call.name,
                        &call.args,
                        search,
                        root_path.as_deref(),
                    );
                    events.push(event);
                    turns.push(AgentTurn::Tool {
                        id: call.id,
                        name: call.name,
                        content,
                    });
                }
            }
            Err(e) => return error_response(e, events),
        }
    }
    error_response(
        "The model asked for more tools than the 6 round limit.".to_string(),
        events,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_endpoint_and_model_are_rejected_without_network_calls() {
        let mut cfg = AiProviderConfig {
            preset_id: "ollama".to_string(),
            name: "Ollama".to_string(),
            group: "local".to_string(),
            format: "ollama".to_string(),
            endpoint: String::new(),
            api_key: String::new(),
            model: "llama3.1".to_string(),
            enabled: true,
            last_status: None,
            last_checked_at: None,
        };
        let probe = probe_provider(&cfg);
        assert!(!probe.ok);
        cfg.endpoint = "http://127.0.0.1:11434".to_string();
        cfg.model = String::new();
        let chat = run_provider_chat(&cfg, "hello", "system");
        assert!(!chat.ok);
        assert!(chat.error.unwrap_or_default().contains("Model"));
    }

    #[test]
    fn openai_text_extraction_handles_string_and_parts() {
        let s = json!({"choices": [{"message": {"content": "hello"}}]});
        assert_eq!(extract_openai_text(&s), "hello");
        let parts = json!({"choices": [{"message": {"content": [{"text": "a"}, {"text": "b"}]}}]});
        assert_eq!(extract_openai_text(&parts), "ab");
    }

    fn read_http_request(stream: &mut std::net::TcpStream) -> String {
        use std::io::Read;
        let mut data: Vec<u8> = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = stream.read(&mut buf).unwrap_or(0);
            if n == 0 {
                break;
            }
            data.extend_from_slice(&buf[..n]);
            if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                let headers = String::from_utf8_lossy(&data[..pos]).to_ascii_lowercase();
                let length = headers
                    .lines()
                    .find_map(|l| {
                        l.strip_prefix("content-length:")
                            .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                    })
                    .unwrap_or(0);
                if data.len() >= pos + 4 + length {
                    break;
                }
            }
        }
        String::from_utf8_lossy(&data).to_string()
    }

    fn write_http_json(stream: &mut std::net::TcpStream, body: &Value) {
        use std::io::Write;
        let text = body.to_string();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            text.len(),
            text
        );
        let _ = stream.write_all(resp.as_bytes());
    }

    #[test]
    fn agent_loop_executes_search_write_and_edit_tools_against_live_mock_servers() {
        use std::net::TcpListener;
        let search_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let search_addr = search_listener.local_addr().unwrap();
        let search_thread = std::thread::spawn(move || {
            let (mut stream, _) = search_listener.accept().unwrap();
            let req = read_http_request(&mut stream);
            assert!(req.contains("format=json"));
            write_http_json(
                &mut stream,
                &json!({"results": [{"title": "NIST battery note", "url": "https://nist.gov/a", "content": "Runtime is 18 hours"}]}),
            );
        });

        let chat_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let chat_addr = chat_listener.local_addr().unwrap();
        let chat_thread = std::thread::spawn(move || {
            // Round 1: ask for write_file and web_search.
            let (mut s1, _) = chat_listener.accept().unwrap();
            let req1 = read_http_request(&mut s1);
            assert!(req1.contains("\"write_file\"") && req1.contains("\"web_search\""));
            write_http_json(
                &mut s1,
                &json!({"choices": [{"message": {"content": null, "tool_calls": [
                    {"id": "call_1", "type": "function", "function": {"name": "write_file", "arguments": "{\"path\":\"notes/report.md\",\"content\":\"Runtime is 18 hours\"}"}},
                    {"id": "call_2", "type": "function", "function": {"name": "web_search", "arguments": "{\"query\":\"battery runtime\"}"}}
                ]}}]}),
            );
            // Round 2: tool results are present; ask for edit_file.
            let (mut s2, _) = chat_listener.accept().unwrap();
            let req2 = read_http_request(&mut s2);
            assert!(req2.contains("NIST battery note"));
            assert!(req2.contains("Wrote notes/report.md"));
            write_http_json(
                &mut s2,
                &json!({"choices": [{"message": {"content": "", "tool_calls": [
                    {"id": "call_3", "type": "function", "function": {"name": "edit_file", "arguments": "{\"path\":\"notes/report.md\",\"old_text\":\"18 hours\",\"new_text\":\"19 hours\"}"}}
                ]}}]}),
            );
            // Round 3: final answer.
            let (mut s3, _) = chat_listener.accept().unwrap();
            let req3 = read_http_request(&mut s3);
            assert!(req3.contains("Edited notes/report.md"));
            write_http_json(
                &mut s3,
                &json!({"choices": [{"message": {"content": "Saved and verified with the NIST source."}}]}),
            );
        });

        let root = std::env::temp_dir().join(format!("solexa_agent_loop_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let config = AiProviderConfig {
            preset_id: "custom-local".to_string(),
            name: "Mock local server".to_string(),
            group: "local".to_string(),
            format: "openai".to_string(),
            endpoint: format!("http://{chat_addr}/v1"),
            api_key: String::new(),
            model: "mock-model".to_string(),
            enabled: true,
            last_status: None,
            last_checked_at: None,
        };
        let search = AiSearchConfig {
            provider: "searxng".to_string(),
            api_key: String::new(),
            local_url: format!("http://{search_addr}"),
        };
        let result = run_ai_agent_loop(
            &config,
            "Check battery runtime and save a note.",
            &search,
            Some(root.to_string_lossy().as_ref()),
        );
        search_thread.join().unwrap();
        chat_thread.join().unwrap();
        assert!(result.ok, "error: {:?}", result.error);
        assert_eq!(result.text, "Saved and verified with the NIST source.");
        let names: Vec<String> = result.events.iter().map(|e| e.name.clone()).collect();
        assert_eq!(names, vec!["write_file", "web_search", "edit_file"]);
        assert!(result.events.iter().all(|e| e.ok));
        let saved = std::fs::read_to_string(root.join("notes/report.md")).unwrap();
        assert_eq!(saved, "Runtime is 19 hours");
        let _ = std::fs::remove_dir_all(&root);
    }
}
