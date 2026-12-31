use crate::intelligence::execute_adversarial_review;
use crate::models::{
    DivergenceBand, EvidenceSource, ExecutionMode, FindingConfidence, Investigation,
    LifecycleStage, LocalModel, PolicyAction, RealityDiffReport, RegionSentiment, SourcePolicyRule,
};
use crate::policy::evaluate_source_against_policies;
use crate::security::sha256_str;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinchpinImpact {
    pub node_id: String,
    pub code: String,
    pub region_name: String,
    pub impact_score: u8,
    pub is_linchpin: bool,
    pub dependent_consensus_count: usize,
    pub dependent_finding_count: usize,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SimulatedFinding {
    pub id: String,
    pub title: String,
    pub original_confidence: FindingConfidence,
    pub simulated_confidence: FindingConfidence,
    pub shifted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CounterfactualResult {
    pub quarantined_node_ids: Vec<String>,
    pub baseline_score: u8,
    pub adjusted_score: u8,
    pub adjusted_band: DivergenceBand,
    pub score_delta: i16,
    pub adjusted_findings: Vec<SimulatedFinding>,
    pub linchpins: Vec<LinchpinImpact>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelVerdict {
    pub model_id: String,
    pub model_name: String,
    pub quantization: String,
    pub verdict: String,
    pub confidence_pct: u8,
    pub rationale: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdversarialDebate {
    pub finding_id: String,
    pub finding_title: String,
    pub prosecutor_challenge: String,
    pub defender_rebuttal: String,
    pub ruling: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JuryResult {
    pub investigation_id: String,
    pub consensus_pct: u8,
    #[serde(default)]
    pub execution_mode: ExecutionMode,
    pub verdicts: Vec<ModelVerdict>,
    pub debates: Vec<AdversarialDebate>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProofNodeDigest {
    pub node_id: String,
    pub code: String,
    pub digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProofPolicyRef {
    pub id: String,
    pub action: PolicyAction,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProofPayload {
    pub findings_count: usize,
    pub consensus_points: Vec<String>,
    pub blind_spots: Vec<String>,
    pub node_digests: Vec<ProofNodeDigest>,
    #[serde(default)]
    pub policy_snapshot: Vec<ProofPolicyRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProofBundle {
    pub format: String,
    #[serde(default = "default_hash_alg")]
    pub hash_algorithm: String,
    pub investigation_id: String,
    pub investigation_name: String,
    pub stage: u8,
    #[serde(default)]
    pub lifecycle_stage: LifecycleStage,
    pub divergence_score: u8,
    pub policy_count: usize,
    pub model_id: String,
    #[serde(default)]
    pub generated_at: String,
    pub merkle_root: String,
    pub payload: ProofPayload,
}

fn default_hash_alg() -> String {
    "sha256".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProofVerificationResult {
    pub valid: bool,
    pub expected_root: String,
    pub actual_root: String,
    pub mismatches: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyDryRunHit {
    pub source_id: String,
    pub domain: String,
    pub before_action: PolicyAction,
    pub after_action: PolicyAction,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyDryRunResult {
    pub pattern: String,
    pub action: PolicyAction,
    pub affected_sources: Vec<PolicyDryRunHit>,
    pub summary: String,
}

/// Real cryptographic SHA-256 helper kept compatible with legacy function name.
pub fn compute_deterministic_hash(input: &str) -> String {
    sha256_str(input)
}

pub fn band_for_score(score: u8) -> DivergenceBand {
    if score <= 30 {
        DivergenceBand::Consensus
    } else if score <= 65 {
        DivergenceBand::RegionalShift
    } else {
        DivergenceBand::MajorSplit
    }
}

pub fn canonical_node_digest(
    node_id: &str,
    code: &str,
    sentiment: RegionSentiment,
    headline_framing: &str,
    raw_payload: &serde_json::Value,
) -> String {
    let sent_str = match sentiment {
        RegionSentiment::Positive => "positive",
        RegionSentiment::Mixed => "mixed",
        RegionSentiment::Skeptical => "skeptical",
        RegionSentiment::Negative => "negative",
        RegionSentiment::Blocked => "blocked",
    };
    let canonical = format!(
        "node|{node_id}|{code}|{sent_str}|{headline_framing}|{}",
        canonical_json_compact(raw_payload)
    );
    sha256_str(&canonical)
}

fn canonical_json_compact(val: &serde_json::Value) -> String {
    match val {
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .into_iter()
                .map(|k| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(k).unwrap_or_default(),
                        canonical_json_compact(&map[k])
                    )
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        serde_json::Value::Array(arr) => {
            let parts: Vec<String> = arr.iter().map(canonical_json_compact).collect();
            format!("[{}]", parts.join(","))
        }
        _ => serde_json::to_string(val).unwrap_or_default(),
    }
}

pub fn compute_canonical_merkle_root(
    investigation_id: &str,
    investigation_name: &str,
    stage: u8,
    divergence_score: u8,
    payload: &ProofPayload,
) -> String {
    let mut lines = vec![
        "SOLEXA-PROOF-V1".to_string(),
        format!("investigation_id:{investigation_id}"),
        format!("investigation_name:{investigation_name}"),
        format!("lifecycle_stage:{stage}"),
        format!("divergence_score:{divergence_score}"),
    ];

    let mut nodes = payload.node_digests.clone();
    nodes.sort_by(|a, b| a.node_id.cmp(&b.node_id));
    for n in nodes {
        lines.push(format!("node:{}|{}|{}", n.node_id, n.code, n.digest));
    }

    let mut consensus = payload.consensus_points.clone();
    consensus.sort();
    for c in consensus {
        lines.push(format!("consensus:{c}"));
    }

    let mut blinds = payload.blind_spots.clone();
    blinds.sort();
    for b in blinds {
        lines.push(format!("blind_spot:{b}"));
    }

    let mut policies = payload.policy_snapshot.clone();
    policies.sort_by(|a, b| a.id.cmp(&b.id));
    for p in policies {
        let act = match p.action {
            PolicyAction::Allow => "allow",
            PolicyAction::Flag => "flag",
            PolicyAction::Block => "block",
        };
        lines.push(format!("policy:{}:{}:{}", p.id, p.enabled, act));
    }

    sha256_str(&lines.join("\n"))
}

pub fn simulate_counterfactual(
    inv: &Investigation,
    diff: &RealityDiffReport,
    quarantined_node_ids: &[String],
) -> CounterfactualResult {
    let q_set: HashSet<&str> = quarantined_node_ids.iter().map(String::as_str).collect();
    let removed_negatives = diff
        .region_breakdowns
        .iter()
        .filter(|r| {
            q_set.contains(r.node_id.as_str())
                && matches!(
                    r.sentiment,
                    RegionSentiment::Negative
                        | RegionSentiment::Blocked
                        | RegionSentiment::Skeptical
                )
        })
        .count() as i16;
    let removed_positives = diff
        .region_breakdowns
        .iter()
        .filter(|r| q_set.contains(r.node_id.as_str()) && r.sentiment == RegionSentiment::Positive)
        .count() as i16;

    let delta = removed_positives * 9 - removed_negatives * 14;
    let adjusted_score = if quarantined_node_ids.is_empty() {
        diff.divergence_score
    } else {
        (diff.divergence_score as i16 + delta).clamp(0, 100) as u8
    };

    let adjusted_findings = inv
        .findings
        .iter()
        .map(|f| {
            let sim = if removed_negatives > 0 && f.confidence == FindingConfidence::Disputed {
                FindingConfidence::Probable
            } else if removed_positives >= 2 && f.confidence == FindingConfidence::Established {
                FindingConfidence::Disputed
            } else if removed_positives == 1 && f.confidence == FindingConfidence::Established {
                FindingConfidence::Probable
            } else if removed_positives >= 1 && f.confidence == FindingConfidence::Probable {
                FindingConfidence::Unverified
            } else {
                f.confidence
            };
            SimulatedFinding {
                id: f.id.clone(),
                title: f.title.clone(),
                original_confidence: f.confidence,
                simulated_confidence: sim,
                shifted: sim != f.confidence,
            }
        })
        .collect();

    let mut linchpins: Vec<LinchpinImpact> = diff
        .region_breakdowns
        .iter()
        .map(|r| {
            let consensus_deps = diff
                .global_consensus
                .iter()
                .filter(|c| c.regions.contains(&r.code))
                .count();
            let blind_deps = diff
                .regional_blind_spots
                .iter()
                .filter(|b| b.regions.contains(&r.code))
                .count();
            let finding_deps = inv
                .findings
                .iter()
                .filter(|f| {
                    f.source_ids
                        .iter()
                        .any(|sid| r.node_id.contains(sid) || r.code == "CH")
                })
                .count()
                .max(usize::from(!inv.findings.is_empty()));
            let raw = consensus_deps * 22
                + finding_deps * 14
                + blind_deps * 12
                + if r.sentiment == RegionSentiment::Negative || r.sentiment == RegionSentiment::Blocked {
                    18
                } else {
                    0
                };
            let impact_score = raw.min(100) as u8;
            let is_linchpin = impact_score >= 60;
            let reason = if is_linchpin {
                format!(
                    "Load-bearing anchor across {consensus_deps} consensus clusters and {blind_deps} divergence drivers."
                )
            } else {
                format!("Supporting node across {consensus_deps} consensus clusters.")
            };
            LinchpinImpact {
                node_id: r.node_id.clone(),
                code: r.code.clone(),
                region_name: r.region_name.clone(),
                impact_score,
                is_linchpin,
                dependent_consensus_count: consensus_deps,
                dependent_finding_count: finding_deps,
                reason,
            }
        })
        .collect();
    linchpins.sort_by(|a, b| b.impact_score.cmp(&a.impact_score));

    CounterfactualResult {
        quarantined_node_ids: quarantined_node_ids.to_vec(),
        baseline_score: diff.divergence_score,
        adjusted_score,
        adjusted_band: band_for_score(adjusted_score),
        score_delta: adjusted_score as i16 - diff.divergence_score as i16,
        adjusted_findings,
        linchpins,
    }
}

pub fn run_adversarial_jury(
    inv: &Investigation,
    models: &[LocalModel],
    _diff: &RealityDiffReport,
    sources: &[EvidenceSource],
) -> JuryResult {
    let (mut result, mode) = execute_adversarial_review(
        &inv.id,
        &inv.objective,
        &inv.findings,
        sources,
        models,
        true,
    );
    result.execution_mode = mode;
    result
}

pub fn build_proof_bundle(
    inv: &Investigation,
    diff: &RealityDiffReport,
    policy_rules: &[SourcePolicyRule],
) -> ProofBundle {
    let node_digests: Vec<ProofNodeDigest> = diff
        .region_breakdowns
        .iter()
        .map(|r| ProofNodeDigest {
            node_id: r.node_id.clone(),
            code: r.code.clone(),
            digest: canonical_node_digest(
                &r.node_id,
                &r.code,
                r.sentiment,
                &r.headline_framing,
                &r.raw_payload,
            ),
        })
        .collect();

    let policy_snapshot: Vec<ProofPolicyRef> = policy_rules
        .iter()
        .map(|p| ProofPolicyRef {
            id: p.id.clone(),
            action: p.action,
            enabled: p.enabled,
        })
        .collect();

    let payload = ProofPayload {
        findings_count: inv.findings.len(),
        consensus_points: diff
            .global_consensus
            .iter()
            .map(|c| c.point.clone())
            .collect(),
        blind_spots: diff
            .regional_blind_spots
            .iter()
            .map(|b| b.point.clone())
            .collect(),
        node_digests,
        policy_snapshot,
    };

    let merkle_root = compute_canonical_merkle_root(
        &inv.id,
        &inv.name,
        diff.stage,
        diff.divergence_score,
        &payload,
    );

    ProofBundle {
        format: "solexa-proof-v1".to_string(),
        hash_algorithm: "sha256".to_string(),
        investigation_id: inv.id.clone(),
        investigation_name: inv.name.clone(),
        stage: diff.stage,
        lifecycle_stage: inv.lifecycle_stage,
        divergence_score: diff.divergence_score,
        policy_count: policy_rules.len(),
        model_id: inv.model_id.clone(),
        generated_at: Utc::now().to_rfc3339(),
        merkle_root,
        payload,
    }
}

pub fn verify_proof_bundle_json(raw_json: &str) -> ProofVerificationResult {
    match serde_json::from_str::<ProofBundle>(raw_json) {
        Ok(parsed) => {
            if parsed.format != "solexa-proof-v1" {
                return ProofVerificationResult {
                    valid: false,
                    expected_root: "solexa-proof-v1".to_string(),
                    actual_root: parsed.format,
                    mismatches: vec!["Unsupported proof bundle format.".to_string()],
                };
            }
            let recomputed = compute_canonical_merkle_root(
                &parsed.investigation_id,
                &parsed.investigation_name,
                parsed.stage,
                parsed.divergence_score,
                &parsed.payload,
            );
            let valid = recomputed == parsed.merkle_root;
            ProofVerificationResult {
                valid,
                expected_root: parsed.merkle_root,
                actual_root: recomputed,
                mismatches: if valid {
                    Vec::new()
                } else {
                    vec![
                        "SHA-256 canonical Merkle root mismatch: sealed payload was altered."
                            .to_string(),
                    ]
                },
            }
        }
        Err(err) => ProofVerificationResult {
            valid: false,
            expected_root: "valid-json".to_string(),
            actual_root: "parse-error".to_string(),
            mismatches: vec![err.to_string()],
        },
    }
}

pub fn simulate_policy_dry_run(
    pattern: &str,
    action: PolicyAction,
    existing_rules: &[SourcePolicyRule],
    sources: &[EvidenceSource],
) -> PolicyDryRunResult {
    let clean = pattern.trim();
    if clean.is_empty() {
        return PolicyDryRunResult {
            pattern: String::new(),
            action,
            affected_sources: Vec::new(),
            summary: "Enter a domain pattern to run a zero-risk policy dry-run.".to_string(),
        };
    }

    let candidate = SourcePolicyRule {
        id: "dry-run".to_string(),
        label: "Dry-Run Candidate".to_string(),
        scope: crate::models::PolicyScope::Global,
        target_type: crate::models::PolicyTargetType::Domain,
        pattern: clean.to_string(),
        action,
        priority: 0,
        min_trust_score: 70,
        enabled: true,
    };

    let mut merged = Vec::with_capacity(existing_rules.len() + 1);
    merged.push(candidate);
    merged.extend_from_slice(existing_rules);

    let mut affected = Vec::new();
    for s in sources {
        let before = evaluate_source_against_policies(&s.domain, existing_rules);
        let after = evaluate_source_against_policies(&s.domain, &merged);
        if before.action != after.action {
            affected.push(PolicyDryRunHit {
                source_id: s.id.clone(),
                domain: s.domain.clone(),
                before_action: before.action,
                after_action: after.action,
            });
        }
    }

    let summary = if affected.is_empty() {
        format!("No indexed sources change verdict under \"{clean}\".")
    } else {
        format!("{} indexed source(s) would shift verdict.", affected.len())
    };

    PolicyDryRunResult {
        pattern: clean.to_string(),
        action,
        affected_sources: affected,
        summary,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::SolexaEngine;
    use crate::models::{CreateInvestigationInput, InvestigationProfile, SourceOriginType};

    fn create_test_investigation(engine: &mut SolexaEngine, name: &str) -> String {
        engine
            .create_investigation(CreateInvestigationInput {
                name: name.to_string(),
                objective: "Verify deterministic behaviour.".to_string(),
                instructions: None,
                profile: InvestigationProfile::DeepVerification,
                model_id: "deterministic-core".to_string(),
                researchers: Vec::new(),
            })
            .unwrap()
            .id
    }

    fn setup_engine_with_flagged_source() -> (SolexaEngine, String) {
        let mut engine = SolexaEngine::in_memory();
        let inv_id = create_test_investigation(&mut engine, "Counterfactual Check");
        engine.test_push_source(EvidenceSource {
            id: "src-test-1".to_string(),
            investigation_id: Some(inv_id.clone()),
            title: "Flagged Mirror".to_string(),
            publisher: "mirror.example".to_string(),
            domain: "mirror.example".to_string(),
            origin_type: SourceOriginType::LocalFile,
            locator: "mirror.txt".to_string(),
            content_sha256: sha256_str("mirror claim"),
            trust_score: 45,
            untrusted_isolated: true,
            published_at: "2026-12-01".to_string(),
            retrieved_at: "2026-12-01T00:00:00Z".to_string(),
            language: "en".to_string(),
            relevance: 60,
            reliability: "low".to_string(),
            policy_status: PolicyAction::Flag,
            extracted_claim: "Mirror claims 420% speedup without metadata.".to_string(),
        });
        (engine, inv_id)
    }

    #[test]
    fn counterfactual_quarantine_reduces_score_when_flagged_node_muted() {
        let (engine, inv_id) = setup_engine_with_flagged_source();
        let inv = engine
            .snapshot()
            .investigations
            .iter()
            .find(|i| i.id == inv_id)
            .unwrap();
        let diff = engine.get_reality_diff(&inv_id);
        assert!(diff.divergence_score > 0);
        let flagged_id = diff
            .region_breakdowns
            .iter()
            .find(|r| r.sentiment == RegionSentiment::Skeptical)
            .map(|r| r.node_id.clone())
            .unwrap();
        let result = simulate_counterfactual(inv, &diff, &[flagged_id]);
        assert!(result.adjusted_score < result.baseline_score);
    }

    #[test]
    fn sha256_proof_bundle_verifies_and_detects_single_byte_tamper() {
        let mut engine = SolexaEngine::in_memory();
        let inv_id = create_test_investigation(&mut engine, "Proof Bundle Check");
        let inv = engine
            .snapshot()
            .investigations
            .iter()
            .find(|i| i.id == inv_id)
            .unwrap()
            .clone();
        let diff = engine.get_reality_diff(&inv.id);
        let rules = engine.snapshot().policy_rules.clone();
        let proof = build_proof_bundle(&inv, &diff, &rules);
        assert_eq!(proof.merkle_root.len(), 64);
        assert_eq!(proof.hash_algorithm, "sha256");
        let json = serde_json::to_string(&proof).unwrap();
        assert!(verify_proof_bundle_json(&json).valid);

        let tampered = json.replacen(
            &format!("\"divergenceScore\":{}", proof.divergence_score),
            &format!("\"divergenceScore\":{}", proof.divergence_score + 1),
            1,
        );
        assert!(!verify_proof_bundle_json(&tampered).valid);
    }
}
