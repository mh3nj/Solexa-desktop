use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvestigationStatus {
    Running,
    Paused,
    Completed,
    Stopped,
    Archived,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LifecycleStage {
    Created,
    Planning,
    Discovery,
    Acquisition,
    Extraction,
    Analysis,
    Verification,
    AdversarialReview,
    Synthesis,
    Completed,
    Paused,
    NeedsHumanReview,
    Cancelled,
    Failed,
    Archived,
}

impl Default for LifecycleStage {
    fn default() -> Self {
        Self::Created
    }
}

impl LifecycleStage {
    pub fn ordered_execution() -> &'static [LifecycleStage] {
        &[
            LifecycleStage::Created,
            LifecycleStage::Planning,
            LifecycleStage::Discovery,
            LifecycleStage::Acquisition,
            LifecycleStage::Extraction,
            LifecycleStage::Analysis,
            LifecycleStage::Verification,
            LifecycleStage::AdversarialReview,
            LifecycleStage::Synthesis,
            LifecycleStage::Completed,
        ]
    }

    pub fn stage_index(&self) -> u8 {
        match self {
            LifecycleStage::Created => 0,
            LifecycleStage::Planning => 1,
            LifecycleStage::Discovery => 2,
            LifecycleStage::Acquisition => 3,
            LifecycleStage::Extraction => 4,
            LifecycleStage::Analysis => 5,
            LifecycleStage::Verification => 6,
            LifecycleStage::AdversarialReview => 7,
            LifecycleStage::Synthesis => 8,
            LifecycleStage::Completed => 9,
            LifecycleStage::Paused
            | LifecycleStage::NeedsHumanReview
            | LifecycleStage::Cancelled
            | LifecycleStage::Failed
            | LifecycleStage::Archived => 9,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            LifecycleStage::Created => "00 · Created",
            LifecycleStage::Planning => "01 · Planning",
            LifecycleStage::Discovery => "02 · Discovery",
            LifecycleStage::Acquisition => "03 · Acquisition",
            LifecycleStage::Extraction => "04 · Extraction",
            LifecycleStage::Analysis => "05 · Analysis",
            LifecycleStage::Verification => "06 · Verification",
            LifecycleStage::AdversarialReview => "07 · Adversarial Review",
            LifecycleStage::Synthesis => "08 · Synthesis",
            LifecycleStage::Completed => "09 · Completed",
            LifecycleStage::Paused => "Paused",
            LifecycleStage::NeedsHumanReview => "Needs Human Review",
            LifecycleStage::Cancelled => "Cancelled",
            LifecycleStage::Failed => "Failed",
            LifecycleStage::Archived => "Archived",
        }
    }

    pub fn can_transition_to(&self, next: LifecycleStage) -> bool {
        if *self == next {
            return true;
        }
        if matches!(
            next,
            LifecycleStage::Paused
                | LifecycleStage::Cancelled
                | LifecycleStage::Failed
                | LifecycleStage::NeedsHumanReview
                | LifecycleStage::Archived
        ) {
            return !matches!(self, LifecycleStage::Archived);
        }
        match self {
            LifecycleStage::Created => next == LifecycleStage::Planning,
            LifecycleStage::Planning => next == LifecycleStage::Discovery,
            LifecycleStage::Discovery => next == LifecycleStage::Acquisition,
            LifecycleStage::Acquisition => next == LifecycleStage::Extraction,
            LifecycleStage::Extraction => next == LifecycleStage::Analysis,
            LifecycleStage::Analysis => next == LifecycleStage::Verification,
            LifecycleStage::Verification => next == LifecycleStage::AdversarialReview,
            LifecycleStage::AdversarialReview => next == LifecycleStage::Synthesis,
            LifecycleStage::Synthesis => next == LifecycleStage::Completed,
            LifecycleStage::Paused | LifecycleStage::NeedsHumanReview => !matches!(
                next,
                LifecycleStage::Archived | LifecycleStage::Cancelled | LifecycleStage::Failed
            ),
            LifecycleStage::Completed | LifecycleStage::Cancelled | LifecycleStage::Failed => {
                next == LifecycleStage::Archived
            }
            LifecycleStage::Archived => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EpistemicCategory {
    VerifiedFact,
    SupportedClaim,
    UnverifiedClaim,
    Hypothesis,
    Assumption,
    Contradiction,
    Unknown,
}

impl Default for EpistemicCategory {
    fn default() -> Self {
        Self::UnverifiedClaim
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionMode {
    Unexecuted,
    LiveProvider,
    OfflineDeterministic,
    DeterministicFixture,
    PreviewSandbox,
}

impl Default for ExecutionMode {
    fn default() -> Self {
        Self::Unexecuted
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderAvailability {
    Configured,
    Available,
    Executing,
    Unavailable,
    Unconfigured,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceOriginType {
    LocalFile,
    WebHttp,
    StructuredDataset,
    FieldPin,
    SeedFixture,
}

impl Default for SourceOriginType {
    fn default() -> Self {
        Self::SeedFixture
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvestigationProfile {
    DeepVerification,
    RapidTriage,
    ComplianceAudit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingConfidence {
    Established,
    Probable,
    Disputed,
    Unverified,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyAction {
    Allow,
    Block,
    Flag,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyScope {
    Global,
    Investigation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyTargetType {
    Domain,
    Url,
    Publisher,
    Keyword,
    Language,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtensionKind {
    CustomResearcher,
    Plugin,
    Skill,
    Mcp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StageStatus {
    Completed,
    Running,
    Pending,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResearchStage {
    pub id: String,
    pub name: String,
    pub researcher: String,
    pub status: StageStatus,
    pub progress: u8,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub id: String,
    pub title: String,
    pub claim: String,
    pub confidence: FindingConfidence,
    #[serde(default)]
    pub category: EpistemicCategory,
    #[serde(default)]
    pub confidence_score: u8,
    pub source_ids: Vec<String>,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Contradiction {
    pub id: String,
    pub topic: String,
    pub claim_a: String,
    pub claim_b: String,
    pub resolved: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReasoningRecord {
    pub id: String,
    pub investigation_id: String,
    pub stage: LifecycleStage,
    pub category: EpistemicCategory,
    pub statement: String,
    pub rationale: String,
    pub confidence_score: u8,
    pub uncertainty_note: String,
    pub evidence_source_ids: Vec<String>,
    pub depends_on_ids: Vec<String>,
    pub execution_mode: ExecutionMode,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LifecycleTransitionEntry {
    pub from_stage: LifecycleStage,
    pub to_stage: LifecycleStage,
    pub reason: String,
    pub actor: String,
    pub timestamp: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Investigation {
    pub id: String,
    pub name: String,
    pub objective: String,
    pub instructions: String,
    pub profile: InvestigationProfile,
    pub status: InvestigationStatus,
    #[serde(default)]
    pub lifecycle_stage: LifecycleStage,
    #[serde(default)]
    pub execution_mode: ExecutionMode,
    pub progress: u8,
    #[serde(default)]
    pub pipeline_stage: Option<u8>,
    pub last_activity: String,
    pub model_id: String,
    pub researchers: Vec<String>,
    pub tags: Vec<String>,
    pub stages: Vec<ResearchStage>,
    pub findings: Vec<Finding>,
    pub contradictions: Vec<Contradiction>,
    pub unresolved_questions: Vec<String>,
    #[serde(default)]
    pub hypotheses: Vec<String>,
    #[serde(default)]
    pub assumptions: Vec<String>,
    #[serde(default)]
    pub reasoning_records: Vec<ReasoningRecord>,
    #[serde(default)]
    pub transition_history: Vec<LifecycleTransitionEntry>,
    #[serde(default)]
    pub run_history: Vec<RunSnapshot>,
    pub executive_summary: String,
    pub conclusion: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateInvestigationInput {
    pub name: String,
    pub objective: String,
    pub instructions: Option<String>,
    pub profile: InvestigationProfile,
    pub model_id: String,
    pub researchers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceSource {
    pub id: String,
    #[serde(default)]
    pub investigation_id: Option<String>,
    pub title: String,
    pub publisher: String,
    pub domain: String,
    #[serde(default)]
    pub origin_type: SourceOriginType,
    #[serde(default)]
    pub locator: String,
    #[serde(default)]
    pub content_sha256: String,
    #[serde(default)]
    pub trust_score: u8,
    #[serde(default)]
    pub untrusted_isolated: bool,
    pub published_at: String,
    pub retrieved_at: String,
    pub language: String,
    pub relevance: u8,
    pub reliability: String,
    pub policy_status: PolicyAction,
    pub extracted_claim: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourcePolicyRule {
    pub id: String,
    pub label: String,
    pub scope: PolicyScope,
    pub target_type: PolicyTargetType,
    pub pattern: String,
    pub action: PolicyAction,
    pub priority: u32,
    pub min_trust_score: u8,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Researcher {
    pub id: String,
    pub name: String,
    pub description: String,
    pub capabilities: Vec<String>,
    pub version: String,
    pub status: String,
    pub dependencies: Vec<String>,
    pub permissions: Vec<String>,
    pub memory_mb: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtensionItem {
    pub id: String,
    pub name: String,
    pub kind: ExtensionKind,
    pub version: String,
    pub compatible: bool,
    pub enabled: bool,
    pub description: String,
    pub permissions: Vec<String>,
    pub sensitive_permissions: bool,
    pub dependencies: Vec<String>,
    pub update_available: Option<String>,
    #[serde(default)]
    pub manifest: Option<ExtensionManifest>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtensionManifest {
    pub schema_version: String,
    pub id: String,
    pub name: String,
    pub version: String,
    pub kind: ExtensionKind,
    pub entrypoint: String,
    #[serde(default)]
    pub args: Vec<String>,
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    #[serde(default = "default_ext_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub dependencies: Vec<String>,
}

fn default_ext_timeout_ms() -> u64 {
    10_000
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalModel {
    pub id: String,
    pub name: String,
    pub architecture: String,
    pub quantization: String,
    pub parameters: String,
    pub file_size_gb: f32,
    pub context_length: u32,
    pub vram_required_mb: u32,
    pub loaded: bool,
    pub compatible: bool,
    pub tokens_per_sec: f32,
    pub ttft_ms: u32,
    #[serde(default = "default_provider_kind")]
    pub provider_kind: String,
    #[serde(default)]
    pub endpoint_url: Option<String>,
    #[serde(default = "default_provider_availability")]
    pub availability: ProviderAvailability,
}

fn default_provider_kind() -> String {
    "ollama".to_string()
}

fn default_provider_availability() -> ProviderAvailability {
    ProviderAvailability::Configured
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderHealth {
    pub provider_id: String,
    pub provider_name: String,
    pub kind: String,
    pub endpoint: String,
    pub availability: ProviderAvailability,
    pub discovered_models: Vec<String>,
    pub latency_ms: Option<u64>,
    pub message: String,
    pub checked_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivityEvent {
    pub id: String,
    pub category: String,
    pub severity: String,
    pub title: String,
    pub detail: String,
    pub timestamp: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemResources {
    pub cpu_pct: u8,
    pub ram_used_gb: f32,
    pub ram_total_gb: f32,
    pub gpu_pct: u8,
    pub vram_used_gb: f32,
    pub vram_total_gb: f32,
    pub storage_used_gb: f32,
    pub storage_total_gb: f32,
    pub active_model: String,
    pub queue_depth: u32,
    #[serde(default)]
    pub gpu_telemetry_available: bool,
    #[serde(default)]
    pub sampled_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Queued,
    Running,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutionJob {
    pub id: String,
    pub investigation_id: String,
    pub stage: LifecycleStage,
    pub priority: u8,
    pub status: JobStatus,
    pub attempts: u32,
    pub max_retries: u32,
    pub error_message: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvaluationRun {
    pub id: String,
    pub suite_name: String,
    pub baseline_run_id: Option<String>,
    pub cases_total: usize,
    pub cases_passed: usize,
    pub precision_pct: f64,
    pub recall_pct: f64,
    pub avg_latency_ms: f64,
    pub regression_detected: bool,
    pub notes: String,
    pub executed_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEntry {
    pub seq: i64,
    pub timestamp: String,
    pub actor: String,
    pub action: String,
    pub target_id: String,
    pub payload_sha256: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditVerificationResult {
    pub valid: bool,
    pub entries_checked: usize,
    pub broken_at_seq: Option<i64>,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GeoNodeKind {
    Core,
    Source,
    Finding,
    Contradiction,
    Mobile,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeoNode {
    pub id: String,
    pub label: String,
    pub region: String,
    pub lat: f64,
    pub lon: f64,
    pub kind: GeoNodeKind,
    pub status: String,
    pub detail: String,
    pub confidence_score: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GeoArcKind {
    Corroboration,
    Contradiction,
    Sync,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeoArc {
    pub id: String,
    pub from_id: String,
    pub to_id: String,
    pub kind: GeoArcKind,
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeoGraphData {
    pub nodes: Vec<GeoNode>,
    pub arcs: Vec<GeoArc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DivergenceBand {
    Consensus,
    RegionalShift,
    MajorSplit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegionSentiment {
    Positive,
    Mixed,
    Skeptical,
    Negative,
    Blocked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsensusPoint {
    pub point: String,
    pub regions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlindSpot {
    pub point: String,
    pub regions: Vec<String>,
    pub why_it_matters: String,
    pub source_urls: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegionSourceRef {
    pub title: String,
    pub url: String,
    pub reliability: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegionAnalysis {
    pub node_id: String,
    pub code: String,
    pub region_name: String,
    pub sentiment: RegionSentiment,
    pub headline_framing: String,
    pub translated_takeaways: Vec<String>,
    pub key_entities: Vec<String>,
    pub prices_or_specs: BTreeMap<String, String>,
    pub sources: Vec<RegionSourceRef>,
    pub raw_payload: serde_json::Value,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RealityDiffReport {
    pub investigation_id: String,
    pub stage: u8,
    pub stage_name: String,
    #[serde(default)]
    pub execution_mode: ExecutionMode,
    pub divergence_score: u8,
    pub divergence_band: DivergenceBand,
    pub global_consensus: Vec<ConsensusPoint>,
    pub regional_blind_spots: Vec<BlindSpot>,
    pub region_breakdowns: Vec<RegionAnalysis>,
    pub summary: String,
    pub stage_notes: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LatticeLinkKind {
    Sync,
    Drift,
    Split,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LatticeNode {
    pub code: String,
    pub node_id: String,
    pub region_name: String,
    pub sentiment: RegionSentiment,
    pub drift: f64,
    pub align: f64,
    pub solo_count: usize,
    pub dead: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LatticeLink {
    pub a: String,
    pub b: String,
    pub affinity: f64,
    pub kind: LatticeLinkKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LatticeGraph {
    pub nodes: Vec<LatticeNode>,
    pub links: Vec<LatticeLink>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunSnapshot {
    pub id: String,
    pub timestamp: String,
    pub divergence_score: u8,
    pub findings_count: usize,
    pub established_count: usize,
    pub probable_count: usize,
    pub contradictions_count: usize,
    pub claim: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiProviderConfig {
    pub preset_id: String,
    pub name: String,
    pub group: String,
    pub format: String,
    pub endpoint: String,
    #[serde(default)]
    pub api_key: String,
    pub model: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub last_status: Option<String>,
    #[serde(default)]
    pub last_checked_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderProbe {
    pub ok: bool,
    pub models: Vec<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiChatResponse {
    pub ok: bool,
    pub text: String,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiSearchConfig {
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub api_key: String,
    #[serde(default)]
    pub local_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiToolEvent {
    pub round: usize,
    pub name: String,
    pub ok: bool,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiAgentResponse {
    pub ok: bool,
    pub text: String,
    #[serde(default)]
    pub events: Vec<AiToolEvent>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncBundleV1 {
    pub format: String,
    pub exported_at: String,
    pub source_platform: String,
    pub bundle_sha256: String,
    pub investigations: Vec<Investigation>,
    pub sources: Vec<EvidenceSource>,
    pub policy_rules: Vec<SourcePolicyRule>,
}
