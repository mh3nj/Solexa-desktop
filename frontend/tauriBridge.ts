/**
 * Typed IPC client connecting SOLEXA's Workspace-first React UI to the Tauri v2 Rust backend.
 * Detects native runtime via window.__TAURI_INTERNALS__ and reports honest mode separation
 * when running outside Tauri in browser preview.
 */

export type DesktopStartupMode = "off" | "app" | "tray";

export interface DesktopSettingsPayload {
  startupMode: DesktopStartupMode;
  closeToTray: boolean;
  language: string;
  activeThemeId: string;
}

type InvokeFn = <T>(cmd: string, args?: Record<string, unknown>) => Promise<T>;

export function isTauriRuntime(): boolean {
  if (typeof window === "undefined") return false;
  const internals = (window as unknown as {
    __TAURI_INTERNALS__?: { invoke?: InvokeFn };
  }).__TAURI_INTERNALS__;
  return typeof internals?.invoke === "function";
}

function getTauriInvoke(): InvokeFn | null {
  if (typeof window === "undefined") return null;
  const internals = (window as unknown as {
    __TAURI_INTERNALS__?: { invoke?: InvokeFn };
  }).__TAURI_INTERNALS__;
  return internals?.invoke ?? null;
}

export async function invokeTauri<T>(
  cmd: string,
  args?: Record<string, unknown>
): Promise<T | null> {
  const invoke = getTauriInvoke();
  if (!invoke) return null;
  return invoke<T>(cmd, args);
}

export const desktopIpc = {
  isNativeDesktop: () => isTauriRuntime(),
  getBootstrapState: () => invokeTauri("get_bootstrap_state"),
  createInvestigation: (input: {
    name: string;
    objective: string;
    instructions?: string;
    profile: string;
    modelId: string;
    researchers: string[];
  }) => invokeTauri("create_investigation", { input }),
  transitionInvestigation: (id: string, status: string) =>
    invokeTauri("transition_investigation", { id, status }),
  transitionLifecycleStage: (id: string, nextStage: string, reason: string) =>
    invokeTauri("transition_lifecycle_stage_cmd", { id, nextStage, reason }),
  evaluateSource: (target: string) => invokeTauri("evaluate_source", { target }),
  togglePolicyRule: (id: string) => invokeTauri("toggle_policy_rule", { id }),
  addPolicyRule: (rule: {
    id: string;
    label: string;
    scope: string;
    targetType: string;
    pattern: string;
    action: string;
    priority: number;
    minTrustScore: number;
    enabled: boolean;
  }) => invokeTauri("add_policy_rule", { rule }),
  deletePolicyRule: (id: string) => invokeTauri("delete_policy_rule", { id }),
  toggleExtension: (id: string, confirmedSensitive: boolean) =>
    invokeTauri("toggle_extension", { id, confirmedSensitive }),
  executeExtension: (extensionId: string, inputPayload: unknown) =>
    invokeTauri("execute_extension_cmd", { extensionId, inputPayload }),
  ingestLocalFile: (investigationId: string, path: string) =>
    invokeTauri("ingest_local_file_cmd", { investigationId, path }),
  ingestWebUrl: (investigationId: string, url: string) =>
    invokeTauri("ingest_web_url_cmd", { investigationId, url }),
  runDeterministicAnalysis: (investigationId: string) =>
    invokeTauri("run_deterministic_analysis_cmd", { investigationId }),
  probeProviders: () => invokeTauri("probe_providers_cmd"),
  refreshTelemetry: () => invokeTauri("refresh_telemetry_cmd"),
  runMlopsEvaluation: () => invokeTauri("run_mlops_evaluation_cmd"),
  listEvalRuns: () => invokeTauri("list_eval_runs_cmd"),
  verifyAuditChain: () => invokeTauri("verify_audit_chain_cmd"),
  listAuditEntries: (limit = 50) => invokeTauri("list_audit_entries_cmd", { limit }),
  enqueueJob: (investigationId: string, stage: string, priority: number) =>
    invokeTauri("enqueue_job_cmd", { investigationId, stage, priority }),
  cancelJob: (jobId: string) => invokeTauri("cancel_job_cmd", { jobId }),
  listJobs: () => invokeTauri("list_jobs_cmd"),
  exportSyncBundle: () => invokeTauri("export_sync_bundle_cmd"),
  importSyncBundle: (bundle: unknown) => invokeTauri("import_sync_bundle_cmd", { bundle }),
  applyTheme: (id: string) => invokeTauri("apply_theme", { id }),
  upsertCustomTheme: (theme: unknown, apply: boolean) =>
    invokeTauri("upsert_custom_theme", { theme, apply }),
  deleteCustomTheme: (id: string) => invokeTauri("delete_custom_theme", { id }),
  toggleRunAtStartup: () =>
    invokeTauri<DesktopSettingsPayload>("toggle_run_at_startup_cmd"),
  toggleRunAtStartupInTray: () =>
    invokeTauri<DesktopSettingsPayload>("toggle_run_at_startup_in_tray_cmd"),
  setCloseToTray: (enabled: boolean) =>
    invokeTauri<DesktopSettingsPayload>("set_close_to_tray_cmd", { enabled }),
  setLanguage: (lang: string) =>
    invokeTauri<DesktopSettingsPayload>("set_language_cmd", { lang }),
  getEarthGraph: (investigationId: string) =>
    invokeTauri("get_earth_graph", { investigationId }),
  getRealityDiff: (investigationId: string) =>
    invokeTauri("get_reality_diff", { investigationId }),
  advancePipelineStage: (id: string, explicitStage?: number) =>
    invokeTauri("advance_pipeline_stage_cmd", { id, explicitStage }),
  simulateCounterfactual: (investigationId: string, quarantinedNodeIds: string[]) =>
    invokeTauri("simulate_counterfactual_cmd", { investigationId, quarantinedNodeIds }),
  runAdversarialJury: (investigationId: string) =>
    invokeTauri("run_adversarial_jury_cmd", { investigationId }),
  buildProofBundle: (investigationId: string) =>
    invokeTauri("build_proof_bundle_cmd", { investigationId }),
  verifyProofBundle: (rawJson: string) =>
    invokeTauri("verify_proof_bundle_cmd", { rawJson }),
  simulatePolicyDryRun: (pattern: string, action: "allow" | "flag" | "block") =>
    invokeTauri("simulate_policy_dry_run_cmd", { pattern, action }),
  saveAiProvider: (config: unknown) => invokeTauri("save_ai_provider_cmd", { config }),
  deleteAiProvider: (presetId: string) =>
    invokeTauri("delete_ai_provider_cmd", { presetId }),
  probeAiProvider: (config: unknown) =>
    invokeTauri("probe_ai_provider_cmd", { config }),
  runAiChat: (config: unknown, prompt: string) =>
    invokeTauri("run_ai_chat_cmd", { config, prompt }),
  pickAiFolder: () => invokeTauri("pick_ai_folder_cmd"),
  runAiAgent: (config: unknown, prompt: string, search: unknown, workspaceRoot: string | null) =>
    invokeTauri("run_ai_agent_cmd", { config, prompt, search, workspaceRoot }),
  importBackup: (rawJson: string) => invokeTauri("import_backup_cmd", { rawJson }),
};
