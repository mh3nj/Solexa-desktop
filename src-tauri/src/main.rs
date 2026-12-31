#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod state;

use solexa_core::{
    build_proof_bundle, run_adversarial_jury, simulate_counterfactual, simulate_policy_dry_run,
    themes::parse_hex_rgb, verify_proof_bundle_json, AiAgentResponse, AiChatResponse,
    AiProviderConfig, AiSearchConfig, AuditEntry, AuditVerificationResult, CounterfactualResult,
    CreateInvestigationInput, DesktopSettings, EvaluationRun, EvidenceSource, ExecutionJob,
    ExtensionExecutionResult, ExtensionItem, GeoGraphData, Investigation, InvestigationStatus,
    JuryResult, LifecycleStage, PersistedStore, PolicyAction, PolicyDryRunResult, PolicyEvaluation,
    ProofBundle, ProofVerificationResult, ProviderHealth, ProviderProbe, RealityDiffReport,
    SolexaEngine, SourcePolicyRule, StartupMode, SyncBundleV1, SystemResources, Theme,
};
use state::AppState;
use tauri::{
    image::Image,
    menu::{Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Manager, State, WindowEvent,
};
use tauri_plugin_autostart::{MacosLauncher, ManagerExt};

const TRAY_ID: &str = "solexa-tray";

/// Renders a 32x32 RGBA silhouette icon in the SOLEXA ribbon shape,
/// dynamically tinted with the active Theme Studio `accent` hex color.
fn render_tinted_tray_icon(accent_hex: &str) -> Image<'static> {
    let (r, g, b) = parse_hex_rgb(accent_hex).unwrap_or((227, 168, 87));
    let size = 32usize;
    let mut rgba = vec![0u8; size * size * 4];

    for y in 0..size {
        let ny = y as f32 / (size as f32 - 1.0);
        for x in 0..size {
            let nx = x as f32 / (size as f32 - 1.0);
            // Stylized SOLEXA ribbon silhouette inside normalized [0, 1] square
            let top_arch = ny >= 0.10 && ny <= 0.45 && nx >= 0.14 && nx <= 0.90;
            let diag_curve = (nx - (0.30 + 0.38 * (ny * std::f32::consts::PI).sin())).abs() < 0.20;
            let base_fold =
                ny >= 0.68 && ny <= 0.90 && nx >= 0.16 && nx <= 0.88 && nx + (1.0 - ny) > 0.40;
            let right_stem = nx >= 0.62 && nx <= 0.90 && ny >= 0.10 && ny <= 0.82;

            let inside =
                ((top_arch && (nx > 0.24 || ny > 0.20)) || diag_curve || base_fold || right_stem)
                    && nx >= 0.10
                    && nx <= 0.92
                    && ny >= 0.08
                    && ny <= 0.92;

            if inside {
                let idx = (y * size + x) * 4;
                rgba[idx] = r;
                rgba[idx + 1] = g;
                rgba[idx + 2] = b;
                rgba[idx + 3] = 255;
            }
        }
    }

    Image::new_owned(rgba, size as u32, size as u32)
}

fn update_tray_theme_icon(app: &AppHandle, accent_hex: &str) {
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let _ = tray.set_icon(Some(render_tinted_tray_icon(accent_hex)));
    }
}

fn sync_autostart(app: &AppHandle, mode: StartupMode) {
    let autostart = app.autolaunch();
    match mode {
        StartupMode::Off => {
            let _ = autostart.disable();
        }
        StartupMode::App | StartupMode::Tray => {
            let _ = autostart.enable();
        }
    }
}

fn show_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.show();
        let _ = win.unminimize();
        let _ = win.set_focus();
    }
}

#[tauri::command]
fn get_bootstrap_state(state: State<AppState>) -> Result<(PersistedStore, Vec<Theme>), String> {
    let guard = state.engine.lock().map_err(|e| e.to_string())?;
    Ok((guard.snapshot().clone(), guard.all_themes()))
}

#[tauri::command]
fn create_investigation(
    state: State<AppState>,
    input: CreateInvestigationInput,
) -> Result<Investigation, String> {
    let mut guard = state.engine.lock().map_err(|e| e.to_string())?;
    guard.create_investigation(input).map_err(|e| e.to_string())
}

#[tauri::command]
fn transition_investigation(
    state: State<AppState>,
    id: String,
    status: InvestigationStatus,
) -> Result<Investigation, String> {
    let mut guard = state.engine.lock().map_err(|e| e.to_string())?;
    guard
        .transition_investigation(&id, status)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn evaluate_source(state: State<AppState>, target: String) -> Result<PolicyEvaluation, String> {
    let guard = state.engine.lock().map_err(|e| e.to_string())?;
    Ok(guard.evaluate_source(&target))
}

#[tauri::command]
fn toggle_policy_rule(state: State<AppState>, id: String) -> Result<SourcePolicyRule, String> {
    let mut guard = state.engine.lock().map_err(|e| e.to_string())?;
    guard.toggle_policy_rule(&id).map_err(|e| e.to_string())
}

#[tauri::command]
fn add_policy_rule(
    state: State<AppState>,
    rule: SourcePolicyRule,
) -> Result<SourcePolicyRule, String> {
    let mut guard = state.engine.lock().map_err(|e| e.to_string())?;
    guard.add_policy_rule(rule).map_err(|e| e.to_string())
}

#[tauri::command]
fn delete_policy_rule(state: State<AppState>, id: String) -> Result<(), String> {
    let mut guard = state.engine.lock().map_err(|e| e.to_string())?;
    guard.delete_policy_rule(&id).map_err(|e| e.to_string())
}

#[tauri::command]
fn toggle_extension(
    state: State<AppState>,
    id: String,
    confirmed_sensitive: bool,
) -> Result<ExtensionItem, String> {
    let mut guard = state.engine.lock().map_err(|e| e.to_string())?;
    guard
        .toggle_extension(&id, confirmed_sensitive)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn apply_theme(app: AppHandle, state: State<AppState>, id: String) -> Result<Theme, String> {
    let mut guard = state.engine.lock().map_err(|e| e.to_string())?;
    let theme = guard.apply_theme(&id).map_err(|e| e.to_string())?;
    update_tray_theme_icon(&app, &theme.accent);
    Ok(theme)
}

#[tauri::command]
fn upsert_custom_theme(
    app: AppHandle,
    state: State<AppState>,
    theme: Theme,
    apply: bool,
) -> Result<Theme, String> {
    let mut guard = state.engine.lock().map_err(|e| e.to_string())?;
    let saved = guard
        .upsert_custom_theme(theme, apply)
        .map_err(|e| e.to_string())?;
    if apply {
        update_tray_theme_icon(&app, &saved.accent);
    }
    Ok(saved)
}

#[tauri::command]
fn delete_custom_theme(
    app: AppHandle,
    state: State<AppState>,
    id: String,
) -> Result<Theme, String> {
    let mut guard = state.engine.lock().map_err(|e| e.to_string())?;
    guard.delete_custom_theme(&id).map_err(|e| e.to_string())?;
    let active = guard.active_theme();
    update_tray_theme_icon(&app, &active.accent);
    Ok(active)
}

#[tauri::command]
fn toggle_run_at_startup_cmd(
    app: AppHandle,
    state: State<AppState>,
) -> Result<DesktopSettings, String> {
    let mut guard = state.engine.lock().map_err(|e| e.to_string())?;
    let next = guard.toggle_run_at_startup().map_err(|e| e.to_string())?;
    sync_autostart(&app, next.startup_mode);
    Ok(next)
}

#[tauri::command]
fn toggle_run_at_startup_in_tray_cmd(
    app: AppHandle,
    state: State<AppState>,
) -> Result<DesktopSettings, String> {
    let mut guard = state.engine.lock().map_err(|e| e.to_string())?;
    let next = guard
        .toggle_run_at_startup_in_tray()
        .map_err(|e| e.to_string())?;
    sync_autostart(&app, next.startup_mode);
    Ok(next)
}

#[tauri::command]
fn set_close_to_tray_cmd(state: State<AppState>, enabled: bool) -> Result<DesktopSettings, String> {
    let mut guard = state.engine.lock().map_err(|e| e.to_string())?;
    guard.set_close_to_tray(enabled).map_err(|e| e.to_string())
}

#[tauri::command]
fn set_language_cmd(state: State<AppState>, lang: String) -> Result<DesktopSettings, String> {
    let mut guard = state.engine.lock().map_err(|e| e.to_string())?;
    guard.set_language(&lang).map_err(|e| e.to_string())
}

#[tauri::command]
fn get_earth_graph(
    state: State<AppState>,
    investigation_id: String,
) -> Result<GeoGraphData, String> {
    let guard = state.engine.lock().map_err(|e| e.to_string())?;
    Ok(guard.get_investigation_geo_graph(&investigation_id))
}

#[tauri::command]
fn get_reality_diff(
    state: State<AppState>,
    investigation_id: String,
) -> Result<RealityDiffReport, String> {
    let guard = state.engine.lock().map_err(|e| e.to_string())?;
    Ok(guard.get_reality_diff(&investigation_id))
}

#[tauri::command]
fn advance_pipeline_stage_cmd(
    state: State<AppState>,
    id: String,
    explicit_stage: Option<u8>,
) -> Result<Investigation, String> {
    let mut guard = state.engine.lock().map_err(|e| e.to_string())?;
    guard
        .advance_pipeline_stage(&id, explicit_stage)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn simulate_counterfactual_cmd(
    state: State<AppState>,
    investigation_id: String,
    quarantined_node_ids: Vec<String>,
) -> Result<CounterfactualResult, String> {
    let guard = state.engine.lock().map_err(|e| e.to_string())?;
    let snap = guard.snapshot();
    let inv = snap
        .investigations
        .iter()
        .find(|i| i.id == investigation_id)
        .or_else(|| snap.investigations.first())
        .ok_or_else(|| "No investigation available".to_string())?;
    let diff = guard.get_reality_diff(&inv.id);
    Ok(simulate_counterfactual(inv, &diff, &quarantined_node_ids))
}

#[tauri::command]
fn run_adversarial_jury_cmd(
    state: State<AppState>,
    investigation_id: String,
) -> Result<JuryResult, String> {
    let guard = state.engine.lock().map_err(|e| e.to_string())?;
    let snap = guard.snapshot();
    let inv = snap
        .investigations
        .iter()
        .find(|i| i.id == investigation_id)
        .or_else(|| snap.investigations.first())
        .ok_or_else(|| "No investigation available".to_string())?;
    let diff = guard.get_reality_diff(&inv.id);
    Ok(run_adversarial_jury(
        inv,
        &snap.models,
        &diff,
        &snap.sources,
    ))
}

#[tauri::command]
fn build_proof_bundle_cmd(
    state: State<AppState>,
    investigation_id: String,
) -> Result<ProofBundle, String> {
    let guard = state.engine.lock().map_err(|e| e.to_string())?;
    let snap = guard.snapshot();
    let inv = snap
        .investigations
        .iter()
        .find(|i| i.id == investigation_id)
        .or_else(|| snap.investigations.first())
        .ok_or_else(|| "No investigation available".to_string())?;
    let diff = guard.get_reality_diff(&inv.id);
    Ok(build_proof_bundle(inv, &diff, &snap.policy_rules))
}

#[tauri::command]
fn verify_proof_bundle_cmd(raw_json: String) -> ProofVerificationResult {
    verify_proof_bundle_json(&raw_json)
}

#[tauri::command]
fn simulate_policy_dry_run_cmd(
    state: State<AppState>,
    pattern: String,
    action: PolicyAction,
) -> Result<PolicyDryRunResult, String> {
    let guard = state.engine.lock().map_err(|e| e.to_string())?;
    let snap = guard.snapshot();
    Ok(simulate_policy_dry_run(
        &pattern,
        action,
        &snap.policy_rules,
        &snap.sources,
    ))
}

#[tauri::command]
fn transition_lifecycle_stage_cmd(
    state: State<AppState>,
    id: String,
    next_stage: LifecycleStage,
    reason: String,
) -> Result<Investigation, String> {
    let mut guard = state.engine.lock().map_err(|e| e.to_string())?;
    guard
        .transition_lifecycle_stage(&id, next_stage, &reason)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn ingest_local_file_cmd(
    state: State<AppState>,
    investigation_id: String,
    path: String,
) -> Result<EvidenceSource, String> {
    let mut guard = state.engine.lock().map_err(|e| e.to_string())?;
    guard
        .ingest_local_file(&investigation_id, &path)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn ingest_web_url_cmd(
    state: State<AppState>,
    investigation_id: String,
    url: String,
) -> Result<EvidenceSource, String> {
    let mut guard = state.engine.lock().map_err(|e| e.to_string())?;
    guard
        .ingest_web_url(&investigation_id, &url)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn run_deterministic_analysis_cmd(
    state: State<AppState>,
    investigation_id: String,
) -> Result<Investigation, String> {
    let mut guard = state.engine.lock().map_err(|e| e.to_string())?;
    guard
        .run_deterministic_analysis(&investigation_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn probe_providers_cmd(state: State<AppState>) -> Result<Vec<ProviderHealth>, String> {
    let mut guard = state.engine.lock().map_err(|e| e.to_string())?;
    Ok(guard.probe_providers())
}

#[tauri::command]
fn refresh_telemetry_cmd(state: State<AppState>) -> Result<SystemResources, String> {
    let mut guard = state.engine.lock().map_err(|e| e.to_string())?;
    guard.refresh_telemetry().map_err(|e| e.to_string())
}

#[tauri::command]
fn execute_extension_cmd(
    state: State<AppState>,
    extension_id: String,
    input_payload: serde_json::Value,
) -> Result<ExtensionExecutionResult, String> {
    let mut guard = state.engine.lock().map_err(|e| e.to_string())?;
    guard
        .execute_extension(&extension_id, input_payload)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn enqueue_job_cmd(
    state: State<AppState>,
    investigation_id: String,
    stage: LifecycleStage,
    priority: u8,
) -> Result<ExecutionJob, String> {
    let mut guard = state.engine.lock().map_err(|e| e.to_string())?;
    guard
        .enqueue_job(&investigation_id, stage, priority)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn cancel_job_cmd(state: State<AppState>, job_id: String) -> Result<ExecutionJob, String> {
    let mut guard = state.engine.lock().map_err(|e| e.to_string())?;
    guard.cancel_job(&job_id).map_err(|e| e.to_string())
}

#[tauri::command]
fn list_jobs_cmd(state: State<AppState>) -> Result<Vec<ExecutionJob>, String> {
    let guard = state.engine.lock().map_err(|e| e.to_string())?;
    Ok(guard.list_jobs())
}

#[tauri::command]
fn run_mlops_evaluation_cmd(state: State<AppState>) -> Result<EvaluationRun, String> {
    let mut guard = state.engine.lock().map_err(|e| e.to_string())?;
    guard.run_mlops_evaluation().map_err(|e| e.to_string())
}

#[tauri::command]
fn list_eval_runs_cmd(state: State<AppState>) -> Result<Vec<EvaluationRun>, String> {
    let guard = state.engine.lock().map_err(|e| e.to_string())?;
    guard.list_eval_runs().map_err(|e| e.to_string())
}

#[tauri::command]
fn verify_audit_chain_cmd(state: State<AppState>) -> Result<AuditVerificationResult, String> {
    let guard = state.engine.lock().map_err(|e| e.to_string())?;
    guard.verify_audit_chain().map_err(|e| e.to_string())
}

#[tauri::command]
fn list_audit_entries_cmd(state: State<AppState>, limit: usize) -> Result<Vec<AuditEntry>, String> {
    let guard = state.engine.lock().map_err(|e| e.to_string())?;
    guard.list_audit_entries(limit).map_err(|e| e.to_string())
}

#[tauri::command]
fn list_ai_providers_cmd(state: State<AppState>) -> Result<Vec<AiProviderConfig>, String> {
    let guard = state.engine.lock().map_err(|e| e.to_string())?;
    Ok(guard.list_ai_providers())
}

#[tauri::command]
fn save_ai_provider_cmd(
    state: State<AppState>,
    config: AiProviderConfig,
) -> Result<AiProviderConfig, String> {
    let mut guard = state.engine.lock().map_err(|e| e.to_string())?;
    guard.save_ai_provider(config).map_err(|e| e.to_string())
}

#[tauri::command]
fn delete_ai_provider_cmd(state: State<AppState>, preset_id: String) -> Result<(), String> {
    let mut guard = state.engine.lock().map_err(|e| e.to_string())?;
    guard
        .delete_ai_provider(&preset_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn probe_ai_provider_cmd(
    state: State<AppState>,
    config: AiProviderConfig,
) -> Result<ProviderProbe, String> {
    let mut guard = state.engine.lock().map_err(|e| e.to_string())?;
    Ok(guard.probe_ai_provider(&config))
}

#[tauri::command]
fn run_ai_chat_cmd(
    state: State<AppState>,
    config: AiProviderConfig,
    prompt: String,
) -> Result<AiChatResponse, String> {
    let guard = state.engine.lock().map_err(|e| e.to_string())?;
    Ok(guard.run_ai_chat(&config, &prompt))
}

#[tauri::command]
fn pick_ai_folder_cmd() -> Result<Option<String>, String> {
    Ok(rfd::FileDialog::new()
        .set_title("Select AI workspace folder")
        .pick_folder()
        .map(|path| path.to_string_lossy().to_string()))
}

#[tauri::command]
fn run_ai_agent_cmd(
    state: State<AppState>,
    config: AiProviderConfig,
    prompt: String,
    search: AiSearchConfig,
    workspace_root: Option<String>,
) -> Result<AiAgentResponse, String> {
    let guard = state.engine.lock().map_err(|e| e.to_string())?;
    Ok(guard.run_ai_agent(&config, &prompt, &search, workspace_root.as_deref()))
}

#[tauri::command]
fn export_backup_cmd(state: State<AppState>) -> Result<String, String> {
    let guard = state.engine.lock().map_err(|e| e.to_string())?;
    guard.export_backup_json().map_err(|e| e.to_string())
}

#[tauri::command]
fn import_backup_cmd(state: State<AppState>, raw_json: String) -> Result<PersistedStore, String> {
    let mut guard = state.engine.lock().map_err(|e| e.to_string())?;
    guard
        .import_backup_json(&raw_json)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn export_sync_bundle_cmd(state: State<AppState>) -> Result<SyncBundleV1, String> {
    let guard = state.engine.lock().map_err(|e| e.to_string())?;
    guard.export_sync_bundle().map_err(|e| e.to_string())
}

#[tauri::command]
fn import_sync_bundle_cmd(state: State<AppState>, bundle: SyncBundleV1) -> Result<usize, String> {
    let mut guard = state.engine.lock().map_err(|e| e.to_string())?;
    guard.import_sync_bundle(bundle).map_err(|e| e.to_string())
}

fn main() {
    let launched_via_autostart = std::env::args().any(|a| a == "--autostart");

    tauri::Builder::default()
        .plugin(tauri_plugin_autostart::init(
            MacosLauncher::LaunchAgent,
            Some(vec!["--autostart"]),
        ))
        .setup(move |app| {
            let data_dir = app
                .path()
                .app_data_dir()
                .expect("failed to resolve app data dir");
            let store_path = data_dir.join("solexa-store.json");
            let engine =
                SolexaEngine::open(&store_path).expect("failed to initialize SolexaEngine");

            let initial_theme = engine.active_theme();
            let initial_settings = engine.snapshot().settings.clone();
            app.manage(AppState::new(engine));

            let show_item = MenuItem::with_id(app, "show", "Open Workspace", true, None::<&str>)?;
            let startup_app_item = MenuItem::with_id(
                app,
                "startup_app",
                "Toggle Run at startup",
                true,
                None::<&str>,
            )?;
            let startup_tray_item = MenuItem::with_id(
                app,
                "startup_tray",
                "Toggle Run at startup in tray",
                true,
                None::<&str>,
            )?;
            let quit_item = MenuItem::with_id(app, "quit", "Quit SOLEXA", true, None::<&str>)?;

            let tray_menu = Menu::with_items(
                app,
                &[
                    &show_item,
                    &PredefinedMenuItem::separator(app)?,
                    &startup_app_item,
                    &startup_tray_item,
                    &PredefinedMenuItem::separator(app)?,
                    &quit_item,
                ],
            )?;

            TrayIconBuilder::with_id(TRAY_ID)
                .icon(render_tinted_tray_icon(&initial_theme.accent))
                .tooltip("SOLEXA Desktop")
                .menu(&tray_menu)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "show" => show_main_window(app),
                    "startup_app" => {
                        let next = {
                            let state = app.state::<AppState>();
                            let result = match state.engine.lock() {
                                Ok(mut guard) => guard.toggle_run_at_startup().ok(),
                                Err(_) => None,
                            };
                            result
                        };
                        if let Some(next) = next {
                            sync_autostart(app, next.startup_mode);
                        }
                    }
                    "startup_tray" => {
                        let next = {
                            let state = app.state::<AppState>();
                            let result = match state.engine.lock() {
                                Ok(mut guard) => guard.toggle_run_at_startup_in_tray().ok(),
                                Err(_) => None,
                            };
                            result
                        };
                        if let Some(next) = next {
                            sync_autostart(app, next.startup_mode);
                        }
                    }
                    "quit" => app.exit(0),
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show_main_window(tray.app_handle());
                    }
                })
                .build(app)?;

            sync_autostart(app.handle(), initial_settings.startup_mode);

            if launched_via_autostart && initial_settings.startup_mode == StartupMode::Tray {
                if let Some(win) = app.get_webview_window("main") {
                    let _ = win.hide();
                }
            }

            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let app = window.app_handle();
                let state = app.state::<AppState>();
                let close_to_tray = state
                    .engine
                    .lock()
                    .map(|g| g.snapshot().settings.close_to_tray)
                    .unwrap_or(false);
                if close_to_tray {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_bootstrap_state,
            create_investigation,
            transition_investigation,
            transition_lifecycle_stage_cmd,
            evaluate_source,
            toggle_policy_rule,
            add_policy_rule,
            delete_policy_rule,
            toggle_extension,
            execute_extension_cmd,
            ingest_local_file_cmd,
            ingest_web_url_cmd,
            run_deterministic_analysis_cmd,
            probe_providers_cmd,
            refresh_telemetry_cmd,
            enqueue_job_cmd,
            cancel_job_cmd,
            list_jobs_cmd,
            run_mlops_evaluation_cmd,
            list_eval_runs_cmd,
            verify_audit_chain_cmd,
            list_audit_entries_cmd,
            export_sync_bundle_cmd,
            import_sync_bundle_cmd,
            list_ai_providers_cmd,
            save_ai_provider_cmd,
            delete_ai_provider_cmd,
            probe_ai_provider_cmd,
            run_ai_chat_cmd,
            pick_ai_folder_cmd,
            run_ai_agent_cmd,
            export_backup_cmd,
            import_backup_cmd,
            apply_theme,
            upsert_custom_theme,
            delete_custom_theme,
            toggle_run_at_startup_cmd,
            toggle_run_at_startup_in_tray_cmd,
            set_close_to_tray_cmd,
            set_language_cmd,
            get_earth_graph,
            get_reality_diff,
            advance_pipeline_stage_cmd,
            simulate_counterfactual_cmd,
            run_adversarial_jury_cmd,
            build_proof_bundle_cmd,
            verify_proof_bundle_cmd,
            simulate_policy_dry_run_cmd,
        ])
        .run(tauri::generate_context!())
        .expect("error while running SOLEXA Desktop");
}
