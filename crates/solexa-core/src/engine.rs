use crate::eval::run_evaluation_suite;
use crate::extensions::{execute_sandboxed_extension, ExtensionExecutionResult};
use crate::intelligence::{
    analyze_investigation_evidence, build_investigation_plan, InferenceProvider,
    LocalHttpInferenceProvider,
};
use crate::models::*;
use crate::policy::{evaluate_source_against_policies, PolicyEvaluation};
use crate::power::band_for_score;
use crate::providers::{probe_provider, run_ai_agent_loop, run_provider_chat};
use crate::research::{
    artifact_to_evidence_source, HttpWebResearchProvider, LocalFileResearchProvider,
    ResearchProvider,
};
use crate::runtime::{probe_system_resources, JobOrchestrator};
use crate::security::sha256_str;
use crate::settings::{
    toggle_run_at_startup, toggle_run_at_startup_in_tray, DesktopSettings, StartupMode,
};
use crate::storage::SqliteStore;
use crate::themes::{builtin_themes, find_theme, Theme};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("Serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Validation error: {0}")]
    Validation(String),
    #[error("Security error: {0}")]
    Security(String),
    #[error("Permission confirmation required for extension '{0}'")]
    PermissionConfirmationRequired(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedStore {
    pub settings: DesktopSettings,
    pub custom_themes: Vec<Theme>,
    pub investigations: Vec<Investigation>,
    pub policy_rules: Vec<SourcePolicyRule>,
    pub extensions: Vec<ExtensionItem>,
    pub sources: Vec<EvidenceSource>,
    pub researchers: Vec<Researcher>,
    pub models: Vec<LocalModel>,
    pub activity: Vec<ActivityEvent>,
    pub resources: SystemResources,
    #[serde(default)]
    pub ai_providers: Vec<AiProviderConfig>,
    #[serde(default)]
    pub data_revision: u32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BackupImport {
    format: String,
    #[serde(default)]
    investigations: Vec<Investigation>,
    #[serde(default)]
    sources: Vec<EvidenceSource>,
    #[serde(default)]
    policy_rules: Vec<SourcePolicyRule>,
    #[serde(default)]
    activity: Vec<ActivityEvent>,
    #[serde(default)]
    ai_providers: Vec<AiProviderConfig>,
}

pub struct SolexaEngine {
    db: SqliteStore,
    workspace_root: PathBuf,
    store: PersistedStore,
    orchestrator: JobOrchestrator,
}

impl SolexaEngine {
    pub fn in_memory() -> Self {
        let db = SqliteStore::open_in_memory().expect("failed to initialize in-memory SQLite");
        let store = default_store();
        let mut engine = Self {
            db,
            workspace_root: std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
            store,
            orchestrator: JobOrchestrator::new(2, Vec::new()),
        };
        let _ = engine.persist();
        let _ = engine.db.append_audit(
            "system",
            "engine_init",
            "solexa-core",
            "Initialized in-memory SQLite store",
        );
        engine
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self, CoreError> {
        let db_path = path.as_ref().with_extension("db");
        let legacy_json = path.as_ref().to_path_buf();
        let workspace_root = db_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));

        let db = SqliteStore::open_file(&db_path)?;
        let mut loaded = if let Some(snapshot) = db.load_snapshot()? {
            snapshot
        } else if legacy_json.exists()
            && legacy_json.extension().and_then(|e| e.to_str()) == Some("json")
        {
            let raw = std::fs::read_to_string(&legacy_json)?;
            serde_json::from_str(&raw)?
        } else {
            default_store()
        };
        migrate_store(&mut loaded);

        let jobs = db.list_jobs().unwrap_or_default();
        let mut engine = Self {
            db,
            workspace_root,
            store: loaded,
            orchestrator: JobOrchestrator::new(2, jobs),
        };
        engine.persist()?;
        engine.db.append_audit(
            "system",
            "engine_open",
            "solexa.db",
            &format!("Opened SQLite database at {}", db_path.display()),
        )?;
        Ok(engine)
    }

    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    pub fn set_workspace_root(&mut self, dir: impl AsRef<Path>) -> Result<(), CoreError> {
        let p = dir.as_ref().canonicalize()?;
        self.workspace_root = p;
        Ok(())
    }

    pub fn persist(&mut self) -> Result<(), CoreError> {
        self.db.save_snapshot(&self.store)
    }

    pub fn snapshot(&self) -> &PersistedStore {
        &self.store
    }

    #[cfg(test)]
    pub(crate) fn test_push_source(&mut self, source: EvidenceSource) {
        self.store.sources.push(source);
    }

    pub fn active_theme(&self) -> Theme {
        find_theme(
            &self.store.settings.active_theme_id,
            &self.store.custom_themes,
        )
    }

    pub fn all_themes(&self) -> Vec<Theme> {
        let mut list = self.store.custom_themes.clone();
        list.extend(builtin_themes());
        list
    }

    pub fn apply_theme(&mut self, id: &str) -> Result<Theme, CoreError> {
        let theme = find_theme(id, &self.store.custom_themes);
        self.store.settings.active_theme_id = theme.id.clone();
        self.persist()?;
        self.db
            .append_audit("user", "apply_theme", &theme.id, &theme.name)?;
        Ok(theme)
    }

    pub fn upsert_custom_theme(
        &mut self,
        mut theme: Theme,
        apply: bool,
    ) -> Result<Theme, CoreError> {
        theme.builtin = false;
        if let Some(existing) = self
            .store
            .custom_themes
            .iter_mut()
            .find(|t| t.id == theme.id)
        {
            *existing = theme.clone();
        } else {
            self.store.custom_themes.insert(0, theme.clone());
        }
        if apply {
            self.store.settings.active_theme_id = theme.id.clone();
        }
        self.persist()?;
        Ok(theme)
    }

    pub fn delete_custom_theme(&mut self, id: &str) -> Result<(), CoreError> {
        self.store.custom_themes.retain(|t| t.id != id);
        if self.store.settings.active_theme_id == id {
            self.store.settings.active_theme_id = "solexa-graphite".to_string();
        }
        self.persist()
    }

    pub fn toggle_run_at_startup(&mut self) -> Result<DesktopSettings, CoreError> {
        self.store.settings.startup_mode = toggle_run_at_startup(self.store.settings.startup_mode);
        self.persist()?;
        Ok(self.store.settings.clone())
    }

    pub fn toggle_run_at_startup_in_tray(&mut self) -> Result<DesktopSettings, CoreError> {
        self.store.settings.startup_mode =
            toggle_run_at_startup_in_tray(self.store.settings.startup_mode);
        self.persist()?;
        Ok(self.store.settings.clone())
    }

    pub fn set_close_to_tray(&mut self, enabled: bool) -> Result<DesktopSettings, CoreError> {
        self.store.settings.close_to_tray = enabled;
        self.persist()?;
        Ok(self.store.settings.clone())
    }

    pub fn set_startup_mode(&mut self, mode: StartupMode) -> Result<DesktopSettings, CoreError> {
        self.store.settings.startup_mode = mode;
        self.persist()?;
        Ok(self.store.settings.clone())
    }

    pub fn set_language(&mut self, lang: &str) -> Result<DesktopSettings, CoreError> {
        self.store.settings.language = lang.to_string();
        self.persist()?;
        Ok(self.store.settings.clone())
    }

    /// Creates a new investigation cleanly in `CREATED` stage with deterministic plan tasks,
    /// hypotheses, assumptions, unknowns, and ZERO fabricated findings or fake scores.
    pub fn create_investigation(
        &mut self,
        input: CreateInvestigationInput,
    ) -> Result<Investigation, CoreError> {
        let name = input.name.trim().to_string();
        let objective = input.objective.trim().to_string();
        if name.is_empty() || objective.is_empty() {
            return Err(CoreError::Validation(
                "Investigation name and objective are required.".to_string(),
            ));
        }

        let id = format!("inv-{}", 500 + self.store.investigations.len());
        let researchers = if input.researchers.is_empty() {
            vec!["Local Analysis Engine".to_string()]
        } else {
            input.researchers
        };
        let lead = researchers[0].clone();
        let plan = build_investigation_plan(&name, &objective);
        let now = Utc::now().to_rfc3339();

        let stages = vec![
            ResearchStage {
                id: format!("{id}-s1"),
                name: "01 · Planning & Task Decomposition".to_string(),
                researcher: lead.clone(),
                status: StageStatus::Pending,
                progress: 0,
                summary: plan.tasks[0].clone(),
            },
            ResearchStage {
                id: format!("{id}-s2"),
                name: "02 · Source Discovery & Acquisition".to_string(),
                researcher: lead.clone(),
                status: StageStatus::Pending,
                progress: 0,
                summary: plan.tasks[1].clone(),
            },
            ResearchStage {
                id: format!("{id}-s3"),
                name: "03 · Claim Extraction & Verification".to_string(),
                researcher: lead.clone(),
                status: StageStatus::Pending,
                progress: 0,
                summary: plan.tasks[3].clone(),
            },
            ResearchStage {
                id: format!("{id}-s4"),
                name: "04 · Adversarial Review & Synthesis".to_string(),
                researcher: lead,
                status: StageStatus::Pending,
                progress: 0,
                summary: plan.tasks[4].clone(),
            },
        ];

        let record = Investigation {
            id: id.clone(),
            name: name.clone(),
            objective: objective.clone(),
            instructions: input
                .instructions
                .unwrap_or_else(|| "Verify primary claims with policy-compliant sources.".to_string()),
            profile: input.profile,
            status: InvestigationStatus::Paused,
            lifecycle_stage: LifecycleStage::Created,
            execution_mode: ExecutionMode::Unexecuted,
            progress: 0,
            pipeline_stage: Some(0),
            last_activity: "Created · Awaiting evidence ingestion".to_string(),
            model_id: input.model_id,
            researchers,
            tags: vec!["local-first".to_string()],
            stages,
            findings: Vec::new(),
            contradictions: Vec::new(),
            unresolved_questions: plan.unknowns,
            hypotheses: plan.hypotheses,
            assumptions: plan.assumptions,
            reasoning_records: Vec::new(),
            transition_history: vec![LifecycleTransitionEntry {
                from_stage: LifecycleStage::Created,
                to_stage: LifecycleStage::Created,
                reason: "Investigation initialized in unexecuted state.".to_string(),
                actor: "user".to_string(),
                timestamp: now.clone(),
            }],
            run_history: Vec::new(),
            executive_summary: format!(
                "Investigation \"{name}\" is initialized. Attach local documents or policy-approved URLs and run analysis to generate attributed findings."
            ),
            conclusion: "Not yet executed: zero attributed sources processed.".to_string(),
        };

        self.store.investigations.insert(0, record.clone());
        self.push_activity(
            "investigation",
            "info",
            &format!("Created \"{name}\""),
            "Initialized in CREATED stage with zero fabricated outputs.",
        );
        self.persist()?;
        self.db
            .append_audit("user", "create_investigation", &id, &objective)?;
        Ok(record)
    }

    /// Validates and records strict 10-stage lifecycle transitions.
    pub fn transition_lifecycle_stage(
        &mut self,
        id: &str,
        next_stage: LifecycleStage,
        reason: &str,
    ) -> Result<Investigation, CoreError> {
        let now = Utc::now().to_rfc3339();
        let inv = self
            .store
            .investigations
            .iter_mut()
            .find(|i| i.id == id)
            .ok_or_else(|| CoreError::Validation(format!("Unknown investigation: {id}")))?;

        if !inv.lifecycle_stage.can_transition_to(next_stage) {
            return Err(CoreError::Validation(format!(
                "Invalid lifecycle transition from {:?} to {:?}.",
                inv.lifecycle_stage, next_stage
            )));
        }

        let prev = inv.lifecycle_stage;
        inv.lifecycle_stage = next_stage;
        inv.last_activity = format!("Stage -> {}", next_stage.label());
        inv.transition_history.push(LifecycleTransitionEntry {
            from_stage: prev,
            to_stage: next_stage,
            reason: reason.to_string(),
            actor: "user".to_string(),
            timestamp: now,
        });

        inv.status = match next_stage {
            LifecycleStage::Completed => InvestigationStatus::Completed,
            LifecycleStage::Paused | LifecycleStage::NeedsHumanReview | LifecycleStage::Created => {
                InvestigationStatus::Paused
            }
            LifecycleStage::Cancelled | LifecycleStage::Failed => InvestigationStatus::Stopped,
            LifecycleStage::Archived => InvestigationStatus::Archived,
            _ => InvestigationStatus::Running,
        };
        inv.progress = match next_stage {
            LifecycleStage::Created => 0,
            LifecycleStage::Planning => 12,
            LifecycleStage::Discovery => 24,
            LifecycleStage::Acquisition => 38,
            LifecycleStage::Extraction => 50,
            LifecycleStage::Analysis => 64,
            LifecycleStage::Verification => 76,
            LifecycleStage::AdversarialReview => 88,
            LifecycleStage::Synthesis => 95,
            LifecycleStage::Completed => 100,
            _ => inv.progress,
        };
        let stage_bucket = (next_stage.stage_index() / 3).min(3);
        inv.pipeline_stage = Some(stage_bucket);

        let updated = inv.clone();
        self.persist()?;
        self.db.append_audit(
            "engine",
            "lifecycle_transition",
            id,
            &format!("{prev:?}->{next_stage:?}: {reason}"),
        )?;
        Ok(updated)
    }

    pub fn transition_investigation(
        &mut self,
        id: &str,
        status: InvestigationStatus,
    ) -> Result<Investigation, CoreError> {
        let target_stage = match status {
            InvestigationStatus::Running => LifecycleStage::Analysis,
            InvestigationStatus::Paused => LifecycleStage::Paused,
            InvestigationStatus::Completed => LifecycleStage::Completed,
            InvestigationStatus::Stopped => LifecycleStage::Cancelled,
            InvestigationStatus::Archived => LifecycleStage::Archived,
        };
        let inv = self
            .store
            .investigations
            .iter_mut()
            .find(|i| i.id == id)
            .ok_or_else(|| CoreError::Validation(format!("Unknown investigation: {id}")))?;
        inv.status = status;
        inv.lifecycle_stage = target_stage;
        inv.last_activity = "Updated status".to_string();
        if status == InvestigationStatus::Completed {
            inv.progress = 100;
            inv.pipeline_stage = Some(3);
            for stage in &mut inv.stages {
                stage.status = StageStatus::Completed;
                stage.progress = 100;
            }
        }
        let updated = inv.clone();
        self.persist()?;
        self.db
            .append_audit("user", "transition_status", id, &format!("{status:?}"))?;
        Ok(updated)
    }

    pub fn advance_pipeline_stage(
        &mut self,
        id: &str,
        explicit_stage: Option<u8>,
    ) -> Result<Investigation, CoreError> {
        let inv = self
            .store
            .investigations
            .iter_mut()
            .find(|i| i.id == id)
            .ok_or_else(|| CoreError::Validation(format!("Unknown investigation: {id}")))?;
        let current = resolve_pipeline_stage(inv);
        let next_stage = match explicit_stage {
            Some(s) => s.min(3),
            None => {
                if current >= 3 {
                    0
                } else {
                    current + 1
                }
            }
        };
        let next_progress = match next_stage {
            0 => 25,
            1 => 52,
            2 => 78,
            _ => 100,
        };
        inv.pipeline_stage = Some(next_stage);
        inv.progress = next_progress;
        inv.lifecycle_stage = match next_stage {
            0 => LifecycleStage::Planning,
            1 => LifecycleStage::Acquisition,
            2 => LifecycleStage::Verification,
            _ => LifecycleStage::Completed,
        };
        inv.status = if next_stage >= 3 {
            InvestigationStatus::Completed
        } else {
            InvestigationStatus::Running
        };
        inv.last_activity = "Just now".to_string();
        for (idx, st) in inv.stages.iter_mut().enumerate() {
            if next_stage >= 3 || (idx as u8) < next_stage {
                st.status = StageStatus::Completed;
                st.progress = 100;
            } else if (idx as u8) == next_stage {
                st.status = StageStatus::Running;
                st.progress = next_progress.min(92);
            } else {
                st.status = StageStatus::Pending;
                st.progress = 0;
            }
        }
        let updated = inv.clone();
        self.persist()?;
        Ok(updated)
    }

    /// Real Stage 2 to 4 ingestion: reads a workspace-confined local document or structured dataset,
    /// verifies policy rules, computes SHA-256 digest, extracts claims, and attaches it to the investigation.
    pub fn ingest_local_file(
        &mut self,
        investigation_id: &str,
        relative_or_workspace_path: &str,
    ) -> Result<EvidenceSource, CoreError> {
        let provider = LocalFileResearchProvider;
        let artifact = provider.acquire(
            relative_or_workspace_path,
            &self.workspace_root,
            &self.store.policy_rules,
        )?;
        let src_id = format!("src-{}", 100 + self.store.sources.len() + 1);
        let source = artifact_to_evidence_source(
            src_id.clone(),
            Some(investigation_id.to_string()),
            &artifact,
        );
        self.store.sources.insert(0, source.clone());
        self.push_activity(
            "research",
            if artifact.injection_flags.is_empty() {
                "info"
            } else {
                "warning"
            },
            &format!("Ingested local artifact '{}'", source.title),
            &format!("SHA-256 {}", &source.content_sha256[..16]),
        );
        self.persist()?;
        self.db.append_audit(
            "research",
            "ingest_local_file",
            &source.id,
            &format!("{}:{}", source.locator, source.content_sha256),
        )?;
        Ok(source)
    }

    /// Real Stage 2 to 4 ingestion: SSRF-validated, policy-gated HTTP URL acquisition.
    pub fn ingest_web_url(
        &mut self,
        investigation_id: &str,
        url: &str,
    ) -> Result<EvidenceSource, CoreError> {
        let provider = HttpWebResearchProvider { resolve_dns: true };
        let artifact = provider.acquire(url, &self.workspace_root, &self.store.policy_rules)?;
        let src_id = format!("src-{}", 100 + self.store.sources.len() + 1);
        let source =
            artifact_to_evidence_source(src_id, Some(investigation_id.to_string()), &artifact);
        self.store.sources.insert(0, source.clone());
        self.push_activity(
            "research",
            if artifact.injection_flags.is_empty() {
                "info"
            } else {
                "warning"
            },
            &format!("Retrieved web evidence from {}", source.domain),
            &format!("SHA-256 {}", &source.content_sha256[..16]),
        );
        self.persist()?;
        self.db.append_audit(
            "research",
            "ingest_web_url",
            &source.id,
            &format!("{}:{}", source.locator, source.content_sha256),
        )?;
        Ok(source)
    }

    /// Executes real deterministic analysis & traceable reasoning record generation
    /// over actual EvidenceSource records attached to the investigation.
    pub fn run_deterministic_analysis(
        &mut self,
        investigation_id: &str,
    ) -> Result<Investigation, CoreError> {
        let inv_idx = self
            .store
            .investigations
            .iter()
            .position(|i| i.id == investigation_id)
            .ok_or_else(|| {
                CoreError::Validation(format!("Unknown investigation: {investigation_id}"))
            })?;

        let objective = self.store.investigations[inv_idx].objective.clone();
        let attached_sources: Vec<EvidenceSource> = self
            .store
            .sources
            .iter()
            .filter(|s| s.investigation_id.as_deref() == Some(investigation_id))
            .cloned()
            .collect();

        let analysis =
            analyze_investigation_evidence(investigation_id, &objective, &attached_sources);
        let flagged_sources = attached_sources
            .iter()
            .filter(|s| s.policy_status != PolicyAction::Allow)
            .count();
        let divergence_score =
            (((flagged_sources + analysis.contradictions.len()) * 32).min(95)) as u8;
        let snapshot_ts = Utc::now().to_rfc3339();

        for rec in &analysis.reasoning_records {
            let _ = self.db.upsert_reasoning_record(rec);
        }

        let inv = &mut self.store.investigations[inv_idx];
        inv.findings = analysis.findings;
        inv.contradictions = analysis.contradictions;
        inv.reasoning_records = analysis.reasoning_records;
        inv.unresolved_questions = analysis.unresolved_questions;
        inv.executive_summary = analysis.executive_summary;
        inv.conclusion = analysis.conclusion;
        inv.execution_mode = analysis.execution_mode;
        if inv.findings.is_empty() {
            inv.lifecycle_stage = LifecycleStage::NeedsHumanReview;
            inv.status = InvestigationStatus::Paused;
            inv.progress = 20;
        } else if !inv.contradictions.is_empty() {
            inv.lifecycle_stage = LifecycleStage::NeedsHumanReview;
            inv.status = InvestigationStatus::Paused;
            inv.progress = 76;
            inv.pipeline_stage = Some(2);
        } else {
            inv.lifecycle_stage = LifecycleStage::Synthesis;
            inv.status = InvestigationStatus::Running;
            inv.progress = 90;
            inv.pipeline_stage = Some(2);
        }
        inv.last_activity = "Analyzed attributed sources".to_string();
        let snapshot = RunSnapshot {
            id: format!(
                "run-{}-{}",
                Utc::now().timestamp_millis(),
                inv.run_history.len() + 1
            ),
            timestamp: snapshot_ts,
            divergence_score,
            findings_count: inv.findings.len(),
            established_count: inv
                .findings
                .iter()
                .filter(|f| f.confidence == FindingConfidence::Established)
                .count(),
            probable_count: inv
                .findings
                .iter()
                .filter(|f| f.confidence == FindingConfidence::Probable)
                .count(),
            contradictions_count: inv.contradictions.len(),
            claim: inv.executive_summary.clone(),
        };
        inv.run_history.push(snapshot);
        let overflow = inv.run_history.len().saturating_sub(20);
        if overflow > 0 {
            inv.run_history.drain(0..overflow);
        }

        let updated = inv.clone();
        self.persist()?;
        self.db.append_audit(
            "intelligence",
            "run_deterministic_analysis",
            investigation_id,
            &format!("{} findings", updated.findings.len()),
        )?;
        Ok(updated)
    }

    /// Computes RealityDiff strictly from the investigation's real sources/findings when non-seed,
    /// returning an honest unexecuted state when zero sources exist rather than fabricating NIST/4.2x data.
    pub fn get_reality_diff(&self, investigation_id: &str) -> RealityDiffReport {
        let inv = self
            .store
            .investigations
            .iter()
            .find(|i| i.id == investigation_id)
            .or_else(|| self.store.investigations.first());
        let Some(inv) = inv else {
            return RealityDiffReport {
                investigation_id: investigation_id.to_string(),
                stage: 0,
                stage_name: "00 · Empty Workspace".to_string(),
                execution_mode: ExecutionMode::Unexecuted,
                divergence_score: 0,
                divergence_band: DivergenceBand::Consensus,
                global_consensus: Vec::new(),
                regional_blind_spots: Vec::new(),
                region_breakdowns: Vec::new(),
                summary: "No investigation selected.".to_string(),
                stage_notes: Vec::new(),
            };
        };

        {
            let inv_sources: Vec<&EvidenceSource> = self
                .store
                .sources
                .iter()
                .filter(|s| s.investigation_id.as_deref() == Some(inv.id.as_str()))
                .collect();

            if inv_sources.is_empty() && inv.findings.is_empty() {
                return RealityDiffReport {
                    investigation_id: inv.id.clone(),
                    stage: resolve_pipeline_stage(inv),
                    stage_name: inv.lifecycle_stage.label().to_string(),
                    execution_mode: ExecutionMode::Unexecuted,
                    divergence_score: 0,
                    divergence_band: DivergenceBand::Consensus,
                    global_consensus: Vec::new(),
                    regional_blind_spots: vec![BlindSpot {
                        point: "No attributed evidence sources ingested yet.".to_string(),
                        regions: vec!["LOCAL".to_string()],
                        why_it_matters:
                            "SOLEXA does not fabricate provenance nodes without ingested evidence."
                                .to_string(),
                        source_urls: Vec::new(),
                    }],
                    region_breakdowns: vec![RegionAnalysis {
                        node_id: format!("node-local-{}", inv.id),
                        code: "LOCAL".to_string(),
                        region_name: "Local Workspace".to_string(),
                        sentiment: RegionSentiment::Mixed,
                        headline_framing: format!("{}: awaiting evidence acquisition", inv.name),
                        translated_takeaways: vec![
                            "Attach local workspace files or policy-approved URLs to populate evidence nodes."
                                .to_string(),
                        ],
                        key_entities: Vec::new(),
                        prices_or_specs: BTreeMap::from([(
                            "execution_mode".to_string(),
                            "unexecuted".to_string(),
                        )]),
                        sources: Vec::new(),
                        raw_payload: serde_json::json!({
                            "investigationId": inv.id,
                            "executionMode": "unexecuted",
                            "sourcesCount": 0
                        }),
                        error: None,
                    }],
                    summary:
                        "Not yet executed: attach workspace files or policy-approved URLs and run deterministic analysis."
                            .to_string(),
                    stage_notes: inv.unresolved_questions.clone(),
                };
            }

            let breakdowns: Vec<RegionAnalysis> = inv_sources
                .iter()
                .enumerate()
                .map(|(idx, s)| {
                    let sentiment = match s.policy_status {
                        PolicyAction::Block => RegionSentiment::Blocked,
                        PolicyAction::Flag => RegionSentiment::Skeptical,
                        PolicyAction::Allow if s.trust_score >= 70 => RegionSentiment::Positive,
                        PolicyAction::Allow => RegionSentiment::Mixed,
                    };
                    RegionAnalysis {
                        node_id: format!("node-src-{}", s.id),
                        code: format!("S{:02}", idx + 1),
                        region_name: s.domain.clone(),
                        sentiment,
                        headline_framing: s.extracted_claim.clone(),
                        translated_takeaways: vec![format!(
                            "SHA-256: {} | Trust: {}/100 | Reliability: {}",
                            &s.content_sha256[..s.content_sha256.len().min(12)],
                            s.trust_score,
                            s.reliability
                        )],
                        key_entities: vec![s.publisher.clone(), s.domain.clone()],
                        prices_or_specs: BTreeMap::from([(
                            "trust_score".to_string(),
                            s.trust_score.to_string(),
                        )]),
                        sources: vec![RegionSourceRef {
                            title: s.title.clone(),
                            url: s.locator.clone(),
                            reliability: s.reliability.clone(),
                        }],
                        raw_payload: serde_json::json!({
                            "sourceId": s.id,
                            "sha256": s.content_sha256,
                            "policyStatus": s.policy_status,
                            "trustScore": s.trust_score
                        }),
                        error: None,
                    }
                })
                .collect();

            let disputed_or_flagged = breakdowns
                .iter()
                .filter(|b| {
                    matches!(
                        b.sentiment,
                        RegionSentiment::Negative
                            | RegionSentiment::Blocked
                            | RegionSentiment::Skeptical
                    )
                })
                .count();
            let divergence_score = if breakdowns.is_empty() {
                0
            } else {
                (((disputed_or_flagged + inv.contradictions.len()) * 32).min(95)) as u8
            };
            let consensus: Vec<ConsensusPoint> = inv
                .findings
                .iter()
                .filter(|f| {
                    matches!(
                        f.confidence,
                        FindingConfidence::Established | FindingConfidence::Probable
                    )
                })
                .map(|f| ConsensusPoint {
                    point: f.claim.clone(),
                    regions: breakdowns
                        .iter()
                        .filter(|b| {
                            f.source_ids
                                .iter()
                                .any(|sid| b.node_id == format!("node-src-{}", sid))
                        })
                        .map(|b| b.code.clone())
                        .collect(),
                })
                .collect();
            let blind_spots: Vec<BlindSpot> = inv
                .contradictions
                .iter()
                .map(|c| BlindSpot {
                    point: c.topic.clone(),
                    regions: vec!["DIFF".to_string()],
                    why_it_matters: format!("{} vs {}", c.claim_a, c.claim_b),
                    source_urls: Vec::new(),
                })
                .collect();

            return RealityDiffReport {
                investigation_id: inv.id.clone(),
                stage: resolve_pipeline_stage(inv),
                stage_name: inv.lifecycle_stage.label().to_string(),
                execution_mode: inv.execution_mode,
                divergence_score,
                divergence_band: band_for_score(divergence_score),
                global_consensus: consensus,
                regional_blind_spots: blind_spots,
                region_breakdowns: breakdowns,
                summary: inv.executive_summary.clone(),
                stage_notes: inv.unresolved_questions.clone(),
            };
        }
    }

    pub fn get_investigation_geo_graph(&self, investigation_id: &str) -> GeoGraphData {
        let inv = self
            .store
            .investigations
            .iter()
            .find(|i| i.id == investigation_id)
            .or_else(|| self.store.investigations.first());

        let Some(inv) = inv else {
            return GeoGraphData {
                nodes: Vec::new(),
                arcs: Vec::new(),
            };
        };

        let hub = GeoNode {
            id: format!("node-local-{}", inv.id),
            label: format!("{} (Local Core)", inv.name),
            region: "Local Workspace".to_string(),
            lat: 0.0,
            lon: 0.0,
            kind: GeoNodeKind::Core,
            status: format!("{:?}", inv.execution_mode),
            detail: format!(
                "{} | {} finding(s)",
                inv.lifecycle_stage.label(),
                inv.findings.len()
            ),
            confidence_score: if inv.findings.is_empty() { 0 } else { 85 },
        };

        let mut nodes = vec![hub.clone()];
        let mut arcs = Vec::new();
        let inv_sources: Vec<&EvidenceSource> = self
            .store
            .sources
            .iter()
            .filter(|s| s.investigation_id.as_deref() == Some(inv.id.as_str()))
            .collect();

        for (idx, s) in inv_sources.iter().enumerate() {
            let lat = ((idx as f64 * 27.0) % 100.0) - 45.0;
            let lon = ((idx as f64 * 61.0) % 280.0) - 140.0;
            let node_id = format!("node-src-{}", s.id);
            nodes.push(GeoNode {
                id: node_id.clone(),
                label: s.title.clone(),
                region: s.domain.clone(),
                lat,
                lon,
                kind: if s.policy_status == PolicyAction::Block {
                    GeoNodeKind::Contradiction
                } else {
                    GeoNodeKind::Source
                },
                status: format!("{:?}", s.policy_status),
                detail: s.extracted_claim.clone(),
                confidence_score: s.trust_score,
            });
            arcs.push(GeoArc {
                id: format!("arc-{}", idx + 1),
                from_id: node_id,
                to_id: hub.id.clone(),
                kind: if s.policy_status == PolicyAction::Allow {
                    GeoArcKind::Corroboration
                } else {
                    GeoArcKind::Contradiction
                },
                label: format!("{} ({}%)", s.domain, s.trust_score),
            });
        }

        GeoGraphData { nodes, arcs }
    }

    pub fn evaluate_source(&self, target: &str) -> PolicyEvaluation {
        evaluate_source_against_policies(target, &self.store.policy_rules)
    }

    pub fn toggle_policy_rule(&mut self, id: &str) -> Result<SourcePolicyRule, CoreError> {
        let rule = self
            .store
            .policy_rules
            .iter_mut()
            .find(|r| r.id == id)
            .ok_or_else(|| CoreError::Validation(format!("Unknown policy rule: {id}")))?;
        rule.enabled = !rule.enabled;
        let updated = rule.clone();
        self.persist()?;
        self.db.append_audit(
            "user",
            "toggle_policy_rule",
            id,
            &format!("enabled={}", updated.enabled),
        )?;
        Ok(updated)
    }

    pub fn add_policy_rule(
        &mut self,
        mut rule: SourcePolicyRule,
    ) -> Result<SourcePolicyRule, CoreError> {
        if rule.label.trim().is_empty() || rule.pattern.trim().is_empty() {
            return Err(CoreError::Validation(
                "Policy rule label and pattern are required.".to_string(),
            ));
        }
        if rule.id.trim().is_empty() {
            rule.id = format!("pol-{}", Utc::now().timestamp_millis());
        }
        self.store.policy_rules.push(rule.clone());
        self.persist()?;
        self.db
            .append_audit("user", "add_policy_rule", &rule.id, &rule.pattern)?;
        Ok(rule)
    }

    pub fn delete_policy_rule(&mut self, id: &str) -> Result<(), CoreError> {
        let before = self.store.policy_rules.len();
        self.store.policy_rules.retain(|r| r.id != id);
        if self.store.policy_rules.len() == before {
            return Err(CoreError::Validation(format!("Unknown policy rule: {id}")));
        }
        self.persist()?;
        self.db
            .append_audit("user", "delete_policy_rule", id, "deleted")?;
        Ok(())
    }

    pub fn toggle_extension(
        &mut self,
        id: &str,
        confirmed_sensitive: bool,
    ) -> Result<ExtensionItem, CoreError> {
        let idx = self
            .store
            .extensions
            .iter()
            .position(|e| e.id == id)
            .ok_or_else(|| CoreError::Validation(format!("Unknown extension: {id}")))?;

        let will_enable = !self.store.extensions[idx].enabled;
        if will_enable && self.store.extensions[idx].sensitive_permissions && !confirmed_sensitive {
            return Err(CoreError::PermissionConfirmationRequired(
                self.store.extensions[idx].name.clone(),
            ));
        }

        self.store.extensions[idx].enabled = will_enable;
        let updated = self.store.extensions[idx].clone();
        self.persist()?;
        self.db.append_audit(
            "user",
            "toggle_extension",
            id,
            &format!("enabled={}", updated.enabled),
        )?;
        Ok(updated)
    }

    pub fn execute_extension(
        &mut self,
        extension_id: &str,
        input_payload: serde_json::Value,
    ) -> Result<ExtensionExecutionResult, CoreError> {
        let item = self
            .store
            .extensions
            .iter()
            .find(|e| e.id == extension_id)
            .cloned()
            .ok_or_else(|| CoreError::Validation(format!("Unknown extension: {extension_id}")))?;
        let res = execute_sandboxed_extension(
            &item,
            &self.store.extensions,
            &self.workspace_root,
            input_payload,
        )?;
        self.db.append_audit(
            "extension",
            "execute_sandboxed_extension",
            extension_id,
            &format!("exit_code={}", res.exit_code),
        )?;
        Ok(res)
    }

    /// Refreshes host OS hardware telemetry via `sysinfo`.
    pub fn refresh_telemetry(&mut self) -> Result<SystemResources, CoreError> {
        let active_model = self
            .store
            .models
            .iter()
            .find(|m| m.loaded)
            .map(|m| m.name.clone())
            .unwrap_or_else(|| "None loaded".to_string());
        let queue_depth = self.orchestrator.active_count() as u32;
        let res = probe_system_resources(&active_model, queue_depth);
        self.store.resources = res.clone();
        self.persist()?;
        Ok(res)
    }

    /// Probes configured local inference providers (Ollama default) to report genuine availability.
    pub fn probe_providers(&mut self) -> Vec<ProviderHealth> {
        let ollama = LocalHttpInferenceProvider::ollama_default();
        let health = ollama.probe_health();
        for m in &mut self.store.models {
            if m.provider_kind == "ollama" {
                let matched = health.discovered_models.iter().any(|dm| {
                    dm.to_ascii_lowercase()
                        .contains(&m.id.split('-').next().unwrap_or(""))
                });
                m.availability =
                    if health.availability == ProviderAvailability::Available && matched {
                        ProviderAvailability::Available
                    } else if health.availability == ProviderAvailability::Unavailable {
                        ProviderAvailability::Unavailable
                    } else {
                        ProviderAvailability::Configured
                    };
            }
        }
        let _ = self.persist();
        vec![health]
    }

    pub fn enqueue_job(
        &mut self,
        investigation_id: &str,
        stage: LifecycleStage,
        priority: u8,
    ) -> Result<ExecutionJob, CoreError> {
        let job = self
            .orchestrator
            .enqueue(investigation_id, stage, priority, 2);
        self.db.upsert_job(&job)?;
        Ok(job)
    }

    pub fn cancel_job(&mut self, job_id: &str) -> Result<ExecutionJob, CoreError> {
        let job = self.orchestrator.cancel_job(job_id)?;
        self.db.upsert_job(&job)?;
        Ok(job)
    }

    pub fn list_jobs(&self) -> Vec<ExecutionJob> {
        self.orchestrator.jobs.clone()
    }

    pub fn run_mlops_evaluation(&mut self) -> Result<EvaluationRun, CoreError> {
        let prior = self.db.list_eval_runs()?.into_iter().next();
        let run = run_evaluation_suite(prior.as_ref())?;
        self.db.insert_eval_run(&run)?;
        self.db.append_audit(
            "mlops",
            "run_evaluation_suite",
            &run.id,
            &format!("{}/{} passed", run.cases_passed, run.cases_total),
        )?;
        Ok(run)
    }

    pub fn list_eval_runs(&self) -> Result<Vec<EvaluationRun>, CoreError> {
        self.db.list_eval_runs()
    }

    pub fn list_audit_entries(&self, limit: usize) -> Result<Vec<AuditEntry>, CoreError> {
        self.db.list_audit_entries(limit)
    }

    pub fn verify_audit_chain(&self) -> Result<AuditVerificationResult, CoreError> {
        self.db.verify_audit_chain()
    }

    pub fn list_ai_providers(&self) -> Vec<AiProviderConfig> {
        self.store.ai_providers.clone()
    }

    pub fn save_ai_provider(
        &mut self,
        mut config: AiProviderConfig,
    ) -> Result<AiProviderConfig, CoreError> {
        config.preset_id = config.preset_id.trim().to_string();
        config.endpoint = config.endpoint.trim().trim_end_matches('/').to_string();
        config.model = config.model.trim().to_string();
        if config.preset_id.is_empty() {
            return Err(CoreError::Validation(
                "Provider preset id is required.".to_string(),
            ));
        }
        if let Some(existing) = self
            .store
            .ai_providers
            .iter_mut()
            .find(|p| p.preset_id == config.preset_id)
        {
            let status = existing.last_status.clone();
            let checked = existing.last_checked_at.clone();
            *existing = config.clone();
            existing.last_status = config.last_status.clone().or(status);
            existing.last_checked_at = config.last_checked_at.clone().or(checked);
        } else {
            self.store.ai_providers.push(config.clone());
        }
        self.persist()?;
        self.db.append_audit(
            "user",
            "save_ai_provider",
            &config.preset_id,
            &format!("enabled={}", config.enabled),
        )?;
        Ok(config)
    }

    pub fn delete_ai_provider(&mut self, preset_id: &str) -> Result<(), CoreError> {
        self.store.ai_providers.retain(|p| p.preset_id != preset_id);
        self.persist()?;
        self.db
            .append_audit("user", "delete_ai_provider", preset_id, "removed")?;
        Ok(())
    }

    pub fn probe_ai_provider(&mut self, config: &AiProviderConfig) -> ProviderProbe {
        let result = probe_provider(config);
        let status = if result.ok {
            format!("ok: {}", result.message)
        } else {
            format!("error: {}", result.message)
        };
        if let Some(existing) = self
            .store
            .ai_providers
            .iter_mut()
            .find(|p| p.preset_id == config.preset_id)
        {
            existing.last_status = Some(status);
            existing.last_checked_at = Some(Utc::now().to_rfc3339());
            let _ = self.persist();
        }
        result
    }

    pub fn run_ai_chat(&self, config: &AiProviderConfig, prompt: &str) -> AiChatResponse {
        run_provider_chat(
            config,
            prompt,
            "You are a careful research assistant. Be concise and do not invent facts.",
        )
    }

    pub fn run_ai_agent(
        &self,
        config: &AiProviderConfig,
        prompt: &str,
        search: &AiSearchConfig,
        workspace_root: Option<&str>,
    ) -> AiAgentResponse {
        run_ai_agent_loop(config, prompt, search, workspace_root)
    }

    pub fn export_backup_json(&self) -> Result<String, CoreError> {
        let value = serde_json::json!({
            "format": "solexa-backup-v1",
            "exportedAt": Utc::now().to_rfc3339(),
            "investigations": self.store.investigations,
            "sources": self.store.sources,
            "policyRules": self.store.policy_rules,
            "activity": self.store.activity,
            "aiProviders": self.store.ai_providers,
            "workspaceLayouts": {}
        });
        Ok(serde_json::to_string_pretty(&value)?)
    }

    pub fn import_backup_json(&mut self, raw: &str) -> Result<PersistedStore, CoreError> {
        let parsed: BackupImport = serde_json::from_str(raw)
            .map_err(|e| CoreError::Validation(format!("Invalid backup JSON: {e}")))?;
        if parsed.format != "solexa-backup-v1" {
            return Err(CoreError::Validation(
                "Unsupported backup format. Expected solexa-backup-v1.".to_string(),
            ));
        }
        self.store.investigations = parsed.investigations;
        self.store.sources = parsed.sources;
        self.store.policy_rules = parsed.policy_rules;
        self.store.activity = parsed.activity;
        self.store.ai_providers = parsed.ai_providers;
        self.persist()?;
        self.db.append_audit(
            "user",
            "import_backup",
            "solexa-backup-v1",
            &format!(
                "{} investigations, {} sources",
                self.store.investigations.len(),
                self.store.sources.len()
            ),
        )?;
        Ok(self.store.clone())
    }

    pub fn export_sync_bundle(&self) -> Result<SyncBundleV1, CoreError> {
        let exported_at = Utc::now().to_rfc3339();
        let body = serde_json::to_string(&(
            &self.store.investigations,
            &self.store.sources,
            &self.store.policy_rules,
        ))?;
        Ok(SyncBundleV1 {
            format: "solexa-sync-v1".to_string(),
            exported_at,
            source_platform: "desktop_rust".to_string(),
            bundle_sha256: sha256_str(&body),
            investigations: self.store.investigations.clone(),
            sources: self.store.sources.clone(),
            policy_rules: self.store.policy_rules.clone(),
        })
    }

    pub fn import_sync_bundle(&mut self, bundle: SyncBundleV1) -> Result<usize, CoreError> {
        if bundle.format != "solexa-sync-v1" {
            return Err(CoreError::Validation(
                "Unsupported sync bundle format.".to_string(),
            ));
        }
        let body = serde_json::to_string(&(
            &bundle.investigations,
            &bundle.sources,
            &bundle.policy_rules,
        ))?;
        let computed = sha256_str(&body);
        if computed != bundle.bundle_sha256 {
            return Err(CoreError::Security(
                "Sync bundle SHA-256 verification failed; bundle may be corrupted or tampered."
                    .to_string(),
            ));
        }

        let existing_ids: HashSet<String> = self
            .store
            .investigations
            .iter()
            .map(|i| i.id.clone())
            .collect();
        let mut added = 0usize;
        for inv in bundle.investigations {
            if !existing_ids.contains(&inv.id) {
                self.store.investigations.push(inv);
                added += 1;
            }
        }
        let existing_src_ids: HashSet<String> =
            self.store.sources.iter().map(|s| s.id.clone()).collect();
        for src in bundle.sources {
            if !existing_src_ids.contains(&src.id) {
                self.store.sources.push(src);
            }
        }
        self.persist()?;
        self.db.append_audit(
            "sync",
            "import_sync_bundle",
            &bundle.source_platform,
            &format!("Imported {added} investigation(s)"),
        )?;
        Ok(added)
    }

    fn push_activity(&mut self, category: &str, severity: &str, title: &str, detail: &str) {
        self.store.activity.insert(
            0,
            ActivityEvent {
                id: format!("act-{}", self.store.activity.len() + 10),
                category: category.to_string(),
                severity: severity.to_string(),
                title: title.to_string(),
                detail: detail.to_string(),
                timestamp: Utc::now().to_rfc3339(),
            },
        );
    }
}

fn resolve_pipeline_stage(inv: &Investigation) -> u8 {
    if let Some(s) = inv.pipeline_stage {
        return s.min(3);
    }
    if inv.status == InvestigationStatus::Completed {
        3
    } else if inv.progress >= 70 {
        2
    } else if inv.progress >= 40 {
        1
    } else {
        0
    }
}

const STORE_REVISION: u32 = 2;

/// Removes showcase/seed records that older builds saved into the snapshot.
fn migrate_store(store: &mut PersistedStore) {
    if store.data_revision >= STORE_REVISION {
        return;
    }
    store.investigations.retain(|inv| {
        inv.execution_mode != ExecutionMode::DeterministicFixture
            && !matches!(inv.id.as_str(), "inv-401" | "inv-402" | "inv-403")
    });
    let kept_ids: HashSet<String> = store.investigations.iter().map(|i| i.id.clone()).collect();
    store.sources.retain(|src| {
        src.origin_type != SourceOriginType::SeedFixture
            && src
                .investigation_id
                .as_ref()
                .map(|id| kept_ids.contains(id))
                .unwrap_or(false)
    });
    store
        .policy_rules
        .retain(|rule| !matches!(rule.id.as_str(), "pol-1" | "pol-2" | "pol-3"));
    store
        .extensions
        .retain(|ext| !matches!(ext.id.as_str(), "ext-1" | "ext-2" | "ext-3" | "ext-4"));
    store
        .researchers
        .retain(|res| !matches!(res.id.as_str(), "res-1" | "res-2" | "res-3"));
    store.models.retain(|model| {
        !matches!(
            model.id.as_str(),
            "qwen2.5-14b-q4" | "llama3.1-8b-q5" | "nomic-embed-v1.5"
        )
    });
    store.activity.clear();
    store.data_revision = STORE_REVISION;
}

fn default_store() -> PersistedStore {
    PersistedStore {
        settings: DesktopSettings::default(),
        custom_themes: Vec::new(),
        investigations: Vec::new(),
        policy_rules: Vec::new(),
        extensions: Vec::new(),
        sources: Vec::new(),
        researchers: Vec::new(),
        models: Vec::new(),
        activity: Vec::new(),
        resources: probe_system_resources("No model loaded", 0),
        ai_providers: Vec::new(),
        data_revision: STORE_REVISION,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::themes::parse_theme_json;

    #[test]
    fn startup_settings_are_mutually_exclusive() {
        let mut engine = SolexaEngine::in_memory();
        assert_eq!(engine.snapshot().settings.startup_mode, StartupMode::Off);
        engine.toggle_run_at_startup().unwrap();
        assert_eq!(engine.snapshot().settings.startup_mode, StartupMode::App);
        engine.toggle_run_at_startup_in_tray().unwrap();
        assert_eq!(engine.snapshot().settings.startup_mode, StartupMode::Tray);
        engine.toggle_run_at_startup_in_tray().unwrap();
        assert_eq!(engine.snapshot().settings.startup_mode, StartupMode::Off);
    }

    #[test]
    fn new_investigation_starts_unexecuted_without_fake_findings() {
        let mut engine = SolexaEngine::in_memory();
        let inv = engine
            .create_investigation(CreateInvestigationInput {
                name: "Clean Audit".to_string(),
                objective: "Verify local markdown ledger".to_string(),
                instructions: None,
                profile: InvestigationProfile::DeepVerification,
                model_id: "qwen2.5-14b-q4".to_string(),
                researchers: vec![],
            })
            .unwrap();
        assert_eq!(inv.lifecycle_stage, LifecycleStage::Created);
        assert_eq!(inv.execution_mode, ExecutionMode::Unexecuted);
        assert!(inv.findings.is_empty());

        let diff = engine.get_reality_diff(&inv.id);
        assert_eq!(diff.execution_mode, ExecutionMode::Unexecuted);
        assert_eq!(diff.divergence_score, 0);
    }

    #[test]
    fn ingest_local_file_and_analyze_produces_real_sha256_findings() {
        let tmp = std::env::temp_dir().join("solexa_test_ws");
        let _ = std::fs::create_dir_all(&tmp);
        std::fs::write(
            tmp.join("audit_report.md"),
            "Deterministic local replay reduced variance to 0.0% across SQLite transactions.",
        )
        .unwrap();

        let mut engine = SolexaEngine::in_memory();
        engine.set_workspace_root(&tmp).unwrap();
        let inv = engine
            .create_investigation(CreateInvestigationInput {
                name: "File Audit".to_string(),
                objective: "Check replay report".to_string(),
                instructions: None,
                profile: InvestigationProfile::DeepVerification,
                model_id: "qwen2.5-14b-q4".to_string(),
                researchers: vec![],
            })
            .unwrap();
        let src = engine
            .ingest_local_file(&inv.id, "audit_report.md")
            .unwrap();
        assert_eq!(src.content_sha256.len(), 64);

        let analyzed = engine.run_deterministic_analysis(&inv.id).unwrap();
        assert_eq!(analyzed.execution_mode, ExecutionMode::OfflineDeterministic);
        assert_eq!(analyzed.findings.len(), 1);
        assert!(engine.verify_audit_chain().unwrap().valid);
    }

    #[test]
    fn default_store_starts_completely_empty() {
        let engine = SolexaEngine::in_memory();
        let snap = engine.snapshot();
        assert!(snap.investigations.is_empty());
        assert!(snap.sources.is_empty());
        assert!(snap.policy_rules.is_empty());
        assert!(snap.extensions.is_empty());
        assert!(snap.researchers.is_empty());
        assert!(snap.models.is_empty());
        assert!(snap.activity.is_empty());
    }

    #[test]
    fn permission_gate_blocks_sensitive_extension_without_confirmation() {
        let mut engine = SolexaEngine::in_memory();
        engine.store.extensions.push(ExtensionItem {
            id: "ext-4".to_string(),
            name: "Sensitive Test Extension".to_string(),
            kind: ExtensionKind::Mcp,
            version: "0.1.0".to_string(),
            compatible: true,
            enabled: false,
            description: "Test-only extension.".to_string(),
            permissions: vec!["elevated_subprocess".to_string()],
            sensitive_permissions: true,
            dependencies: vec![],
            update_available: None,
            manifest: None,
        });
        let err = engine.toggle_extension("ext-4", false).unwrap_err();
        assert!(matches!(err, CoreError::PermissionConfirmationRequired(_)));
        let ok = engine.toggle_extension("ext-4", true).unwrap();
        assert!(ok.enabled);
    }

    #[test]
    fn parse_vscode_theme_json_works() {
        let raw = r##"{
          "name": "Firouzeh Dark",
          "type": "dark",
          "colors": {
            "editor.background": "#284141",
            "sideBar.background": "#243b3b",
            "editor.foreground": "#e8f2f2",
            "activityBarBadge.background": "#ef9180"
          }
        }"##;
        let theme = parse_theme_json(raw, "custom-1").unwrap();
        assert_eq!(theme.bg, "#284141");
        assert_eq!(theme.accent, "#ef9180");
    }
}
