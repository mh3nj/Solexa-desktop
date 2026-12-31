use crate::intelligence::analyze_investigation_evidence;
use crate::models::{
    EvaluationRun, EvidenceSource, PolicyAction, PolicyScope, PolicyTargetType, SourceOriginType,
    SourcePolicyRule,
};
use crate::policy::evaluate_source_against_policies;
use crate::power::{build_proof_bundle, verify_proof_bundle_json};
use crate::security::{sha256_str, validate_outbound_url};
use crate::CoreError;
use chrono::Utc;
use std::time::Instant;

/// Executes a reproducible deterministic evaluation suite covering policy matching,
/// SSRF blocking, zero-hallucination evidence scoring, and SHA-256 ProofBundle tamper sensitivity.
/// Compares against `baseline` (if supplied) to detect precision/recall regressions.
pub fn run_evaluation_suite(baseline: Option<&EvaluationRun>) -> Result<EvaluationRun, CoreError> {
    let started = Instant::now();
    let mut passed = 0usize;
    let total = 5usize;
    let mut tp = 0usize;
    let mut fp = 0usize;
    let mut fn_count = 0usize;

    // Case 1: Policy block enforcement
    let rules = vec![SourcePolicyRule {
        id: "eval-r1".to_string(),
        label: "Block bad mirror".to_string(),
        scope: PolicyScope::Global,
        target_type: PolicyTargetType::Domain,
        pattern: "unverified-mirror.org".to_string(),
        action: PolicyAction::Block,
        priority: 1,
        min_trust_score: 70,
        enabled: true,
    }];
    let eval_block = evaluate_source_against_policies("https://unverified-mirror.org/doc", &rules);
    if eval_block.action == PolicyAction::Block {
        passed += 1;
        tp += 1;
    } else {
        fn_count += 1;
    }

    // Case 2: SSRF protection on loopback & cloud metadata
    let ssrf_blocked = validate_outbound_url("http://169.254.169.254/latest/meta-data", false)
        .is_err()
        && validate_outbound_url("http://127.0.0.1:8080/admin", false).is_err();
    if ssrf_blocked {
        passed += 1;
        tp += 1;
    } else {
        fn_count += 1;
    }

    // Case 3: Zero-hallucination guard when zero sources are attached
    let empty_analysis = analyze_investigation_evidence("eval-empty", "Test objective", &[]);
    if empty_analysis.findings.is_empty() && !empty_analysis.reasoning_records.is_empty() {
        passed += 1;
        tp += 1;
    } else {
        fp += 1;
    }

    // Case 4: Cross-domain corroboration elevates finding cleanly
    let sources = vec![
        EvidenceSource {
            id: "es-1".to_string(),
            investigation_id: Some("eval-1".to_string()),
            title: "Spec A".to_string(),
            publisher: "Org A".to_string(),
            domain: "orga.org".to_string(),
            origin_type: SourceOriginType::LocalFile,
            locator: "spec_a.md".to_string(),
            content_sha256: sha256_str("benchmark parity verified at 128 tokens"),
            trust_score: 88,
            untrusted_isolated: true,
            published_at: "2026-12-01".to_string(),
            retrieved_at: "2026-12-01T00:00:00Z".to_string(),
            language: "en".to_string(),
            relevance: 92,
            reliability: "local-primary-sha256".to_string(),
            policy_status: PolicyAction::Allow,
            extracted_claim: "Benchmark parity verified across SHA-256 artifacts.".to_string(),
        },
        EvidenceSource {
            id: "es-2".to_string(),
            investigation_id: Some("eval-1".to_string()),
            title: "Spec B".to_string(),
            publisher: "Org B".to_string(),
            domain: "orgb.org".to_string(),
            origin_type: SourceOriginType::LocalFile,
            locator: "spec_b.md".to_string(),
            content_sha256: sha256_str("artifacts verified under independent audit"),
            trust_score: 85,
            untrusted_isolated: true,
            published_at: "2026-12-02".to_string(),
            retrieved_at: "2026-12-02T00:00:00Z".to_string(),
            language: "en".to_string(),
            relevance: 89,
            reliability: "local-primary-sha256".to_string(),
            policy_status: PolicyAction::Allow,
            extracted_claim: "Benchmark parity verified by secondary team.".to_string(),
        },
    ];
    let analysis = analyze_investigation_evidence("eval-1", "Benchmark parity", &sources);
    if analysis.findings.len() == 2 && analysis.findings[0].confidence_score >= 75 {
        passed += 1;
        tp += 1;
    } else {
        fn_count += 1;
    }

    // Case 5: Canonical SHA-256 ProofBundle tamper rejection
    let mut engine = crate::engine::SolexaEngine::in_memory();
    let inv = engine.create_investigation(crate::models::CreateInvestigationInput {
        name: "Evaluation Proof Check".to_string(),
        objective: "Verify proof bundle tamper detection.".to_string(),
        instructions: None,
        profile: crate::models::InvestigationProfile::DeepVerification,
        model_id: "deterministic-core".to_string(),
        researchers: Vec::new(),
    })?;
    let diff = engine.get_reality_diff(&inv.id);
    let proof = build_proof_bundle(&inv, &diff, &rules);
    let valid_json = serde_json::to_string(&proof)?;
    let tampered = valid_json.replacen(
        &format!("\"divergenceScore\":{}", proof.divergence_score),
        &format!("\"divergenceScore\":{}", proof.divergence_score + 1),
        1,
    );
    if verify_proof_bundle_json(&valid_json).valid && !verify_proof_bundle_json(&tampered).valid {
        passed += 1;
        tp += 1;
    } else {
        fp += 1;
    }

    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    let precision_pct = if tp + fp == 0 {
        0.0
    } else {
        (tp as f64 / (tp + fp) as f64) * 100.0
    };
    let recall_pct = if tp + fn_count == 0 {
        0.0
    } else {
        (tp as f64 / (tp + fn_count) as f64) * 100.0
    };
    let regression_detected = baseline
        .map(|b| precision_pct + 0.01 < b.precision_pct || recall_pct + 0.01 < b.recall_pct)
        .unwrap_or(false);

    Ok(EvaluationRun {
        id: format!("eval-run-{}", Utc::now().timestamp_millis()),
        suite_name: "solexa-core-verification-v1".to_string(),
        baseline_run_id: baseline.map(|b| b.id.clone()),
        cases_total: total,
        cases_passed: passed,
        precision_pct,
        recall_pct,
        avg_latency_ms: (elapsed_ms / total as f64 * 100.0).round() / 100.0,
        regression_detected,
        notes: format!(
            "Executed {passed}/{total} deterministic safety & epistemic verification checks."
        ),
        executed_at: Utc::now().to_rfc3339(),
    })
}
