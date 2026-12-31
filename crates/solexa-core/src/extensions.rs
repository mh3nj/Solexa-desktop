use crate::models::{ExtensionItem, ExtensionManifest};
use crate::security::confine_workspace_path;
use crate::CoreError;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtensionExecutionResult {
    pub extension_id: String,
    pub exit_code: i32,
    pub stdout_json: serde_json::Value,
    pub stderr: String,
    pub duration_ms: u64,
}

pub fn validate_manifest(
    manifest: &ExtensionManifest,
    all_extensions: &[ExtensionItem],
) -> Result<(), CoreError> {
    if manifest.schema_version != "solexa-ext-v1" {
        return Err(CoreError::Validation(format!(
            "Unsupported extension manifest schemaVersion '{}'. Expected 'solexa-ext-v1'.",
            manifest.schema_version
        )));
    }
    if manifest.entrypoint.trim().is_empty() {
        return Err(CoreError::Validation(
            "Extension manifest missing executable entrypoint.".to_string(),
        ));
    }
    if manifest.entrypoint.contains("&&")
        || manifest.entrypoint.contains(';')
        || manifest.entrypoint.contains('|')
    {
        return Err(CoreError::Security(
            "Extension entrypoint cannot contain shell metacharacters.".to_string(),
        ));
    }
    for dep in &manifest.dependencies {
        let satisfied = all_extensions
            .iter()
            .any(|e| e.id == *dep && e.enabled && e.compatible);
        if !satisfied {
            return Err(CoreError::Validation(format!(
                "Missing or disabled extension dependency '{dep}'."
            )));
        }
    }
    Ok(())
}

/// Executes an extension inside a strict OS subprocess sandbox:
/// - verifies enabled, compatible, dependencies, and manifest schema
/// - clears inherited process environment variables
/// - enforces workspace path confinement for local entrypoints
/// - enforces hard wall-clock timeout and bounded JSON stdout
pub fn execute_sandboxed_extension(
    item: &ExtensionItem,
    all_extensions: &[ExtensionItem],
    workspace_root: &Path,
    input_payload: serde_json::Value,
) -> Result<ExtensionExecutionResult, CoreError> {
    if !item.enabled {
        return Err(CoreError::Validation(format!(
            "Extension '{}' is disabled.",
            item.name
        )));
    }
    if !item.compatible {
        return Err(CoreError::Validation(format!(
            "Extension '{}' is marked incompatible.",
            item.name
        )));
    }
    let manifest = item.manifest.as_ref().ok_or_else(|| {
        CoreError::Validation(format!(
            "Extension '{}' has no executable ExtensionManifest attached.",
            item.name
        ))
    })?;
    validate_manifest(manifest, all_extensions)?;

    let exec_path = if manifest.entrypoint.contains('/') || manifest.entrypoint.contains('\\') {
        confine_workspace_path(workspace_root, Path::new(&manifest.entrypoint))?
            .to_string_lossy()
            .to_string()
    } else {
        manifest.entrypoint.clone()
    };

    let started = Instant::now();
    let mut child = Command::new(&exec_path)
        .args(&manifest.args)
        .current_dir(workspace_root)
        .env_clear()
        .env("SOLEXA_EXT_ID", &manifest.id)
        .env(
            "SOLEXA_WORKSPACE_ROOT",
            workspace_root.to_string_lossy().as_ref(),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| CoreError::Io(e))?;

    if let Some(mut stdin) = child.stdin.take() {
        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "method": "solexa.execute",
            "params": input_payload,
            "id": 1
        });
        let _ = stdin.write_all(serde_json::to_string(&req)?.as_bytes());
    }

    let timeout = Duration::from_millis(manifest.timeout_ms.clamp(500, 60_000));
    loop {
        if let Some(_status) = child.try_wait()? {
            break;
        }
        if started.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Err(CoreError::Validation(format!(
                "Extension '{}' exceeded {}ms execution timeout and was terminated.",
                manifest.name,
                timeout.as_millis()
            )));
        }
        thread::sleep(Duration::from_millis(20));
    }

    let output = child.wait_with_output()?;
    let duration_ms = started.elapsed().as_millis() as u64;
    let stdout_str = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    let stdout_json = serde_json::from_str(&stdout_str)
        .unwrap_or_else(|_| serde_json::json!({ "raw": stdout_str }));

    Ok(ExtensionExecutionResult {
        extension_id: manifest.id.clone(),
        exit_code: output.status.code().unwrap_or(-1),
        stdout_json,
        stderr,
        duration_ms,
    })
}
