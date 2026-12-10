use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TestMode {
    Offline,
    Live,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolResult {
    pub name: String,
    pub passed: Option<bool>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestReport {
    pub mode: TestMode,
    pub degraded: bool,
    pub tools: Vec<ToolResult>,
}

impl TestReport {
    pub fn all_passed(&self) -> bool {
        self.tools.iter().all(|t| t.passed.unwrap_or(true))
    }

    pub fn summary_line(&self) -> String {
        let total = self.tools.len();
        let passed = self.tools.iter().filter(|t| t.passed == Some(true)).count();
        let failed = self
            .tools
            .iter()
            .filter(|t| t.passed == Some(false))
            .count();
        let skipped = self.tools.iter().filter(|t| t.passed.is_none()).count();
        let mode = match self.mode {
            TestMode::Offline => "offline",
            TestMode::Live => "live",
        };
        format!(
            "{mode}: {passed} passed, {failed} failed, {skipped} skipped ({total} tools){}",
            if self.degraded {
                "; spec marked degraded"
            } else {
                ""
            }
        )
    }
}
