use crate::models::{PolicyAction, SourcePolicyRule};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyEvaluation {
    pub action: PolicyAction,
    pub matched_rule: Option<SourcePolicyRule>,
}

/// Evaluates a candidate URL, domain, or keyword against enabled rules sorted by ascending priority.
/// Keeps policy eligibility strictly separate from factual reliability scoring.
pub fn evaluate_source_against_policies(
    target: &str,
    rules: &[SourcePolicyRule],
) -> PolicyEvaluation {
    let needle = target.trim().to_lowercase();
    let mut active: Vec<&SourcePolicyRule> = rules.iter().filter(|r| r.enabled).collect();
    active.sort_by_key(|r| r.priority);

    for rule in active {
        let pattern = rule.pattern.trim().to_lowercase();
        if pattern.is_empty() {
            continue;
        }
        if needle.contains(&pattern) {
            return PolicyEvaluation {
                action: rule.action,
                matched_rule: Some(rule.clone()),
            };
        }
    }

    PolicyEvaluation {
        action: PolicyAction::Allow,
        matched_rule: None,
    }
}
