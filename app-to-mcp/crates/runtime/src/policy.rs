//! Minimal policy gate and audit hooks (#73 / prep for #82).
//!
//! `read` and `write` are allowed. `destructive` needs
//! `APP_TO_MCP_ALLOW_DESTRUCTIVE=1` until the cockpit approval cards land.

use app_to_mcp_spec::Risk;
use serde::Serialize;
use thiserror::Error;

const ALLOW_DESTRUCTIVE_ENV: &str = "APP_TO_MCP_ALLOW_DESTRUCTIVE";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PolicyError {
    #[error(
        "tool is destructive; set {ALLOW_DESTRUCTIVE_ENV}=1 to allow, or approve it in the cockpit (later)"
    )]
    DestructiveBlocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow,
}

/// One audit line. Printed as JSON on stderr so hosts can scrape it without
/// mixing it into the MCP stdio framing on stdout.
#[derive(Debug, Clone, Serialize)]
pub struct AuditEvent {
    pub tool: String,
    pub risk: String,
    pub decision: String,
    pub detail: String,
}

impl AuditEvent {
    pub fn emit(&self) {
        if let Ok(line) = serde_json::to_string(self) {
            eprintln!("audit:{line}");
        }
    }
}

pub fn check_policy(tool: &str, risk: Risk) -> Result<PolicyDecision, PolicyError> {
    let decision = match risk {
        Risk::Read | Risk::Write => PolicyDecision::Allow,
        Risk::Destructive => {
            let allowed = std::env::var(ALLOW_DESTRUCTIVE_ENV)
                .map(|value| value == "1" || value.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            if allowed {
                PolicyDecision::Allow
            } else {
                AuditEvent {
                    tool: tool.to_string(),
                    risk: "destructive".to_string(),
                    decision: "deny".to_string(),
                    detail: format!("{ALLOW_DESTRUCTIVE_ENV} not set"),
                }
                .emit();
                return Err(PolicyError::DestructiveBlocked);
            }
        }
    };

    AuditEvent {
        tool: tool.to_string(),
        risk: match risk {
            Risk::Read => "read",
            Risk::Write => "write",
            Risk::Destructive => "destructive",
        }
        .to_string(),
        decision: "allow".to_string(),
        detail: String::new(),
    }
    .emit();

    Ok(decision)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_and_write_are_allowed() {
        assert_eq!(
            check_policy("a", Risk::Read).unwrap(),
            PolicyDecision::Allow
        );
        assert_eq!(
            check_policy("b", Risk::Write).unwrap(),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn destructive_blocked_without_env() {
        // SAFETY: tests in this crate run single-threaded for env mutations.
        unsafe { std::env::remove_var(ALLOW_DESTRUCTIVE_ENV) };
        assert_eq!(
            check_policy("c", Risk::Destructive).unwrap_err(),
            PolicyError::DestructiveBlocked
        );
    }

    #[test]
    fn destructive_allowed_with_env() {
        unsafe { std::env::set_var(ALLOW_DESTRUCTIVE_ENV, "1") };
        let result = check_policy("c", Risk::Destructive);
        unsafe { std::env::remove_var(ALLOW_DESTRUCTIVE_ENV) };
        assert_eq!(result.unwrap(), PolicyDecision::Allow);
    }
}
