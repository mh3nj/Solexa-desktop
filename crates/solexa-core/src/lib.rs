pub mod ai_tools;
pub mod engine;
pub mod eval;
pub mod extensions;
pub mod intelligence;
pub mod models;
pub mod policy;
pub mod power;
pub mod providers;
pub mod research;
pub mod runtime;
pub mod security;
pub mod settings;
pub mod storage;
pub mod themes;

pub use engine::{CoreError, PersistedStore, SolexaEngine};
pub use eval::run_evaluation_suite;
pub use extensions::{execute_sandboxed_extension, validate_manifest, ExtensionExecutionResult};
pub use intelligence::{
    analyze_investigation_evidence, build_investigation_plan, execute_adversarial_review,
    InferenceProvider, InferenceRequest, InferenceResponse, LocalHttpInferenceProvider,
};
pub use models::*;
pub use policy::{evaluate_source_against_policies, PolicyEvaluation};
pub use power::*;
pub use research::{
    artifact_to_evidence_source, extract_primary_claim, AcquiredArtifact, HttpWebResearchProvider,
    LocalFileResearchProvider, ResearchProvider,
};
pub use runtime::{probe_system_resources, JobOrchestrator};
pub use security::{
    confine_workspace_path, isolate_untrusted_content, resolve_secret_reference, sha256_hex,
    sha256_str, validate_outbound_url,
};
pub use settings::{
    toggle_run_at_startup, toggle_run_at_startup_in_tray, DesktopSettings, StartupMode,
};
pub use storage::SqliteStore;
pub use themes::{
    builtin_themes, contrast_ratio, find_theme, parse_theme_json, readable_ink, Theme, ThemeKind,
    SOLEXA_GRAPHITE,
};
