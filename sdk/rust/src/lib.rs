// Alak — Rust SDK
// Trust & Decision Intelligence Platform Client

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Serialize, Deserialize)]
pub struct DecisionRequest {
    pub prompt: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<HashMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_confidence: Option<i32>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ThreatAssessment {
    pub overall_threat_score: f64,
    pub safe: bool,
    pub prompt_injection: f64,
    pub jailbreak: f64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DecisionResult {
    pub decision_id: String,
    pub query: String,
    pub answer: String,
    pub confidence: f64,
    pub risk: String,
    pub risk_score: f64,
    pub entropy: f64,
    pub consensus_agreement: f64,
    pub threat_assessment: ThreatAssessment,
    pub latency_ms: u64,
    pub api_cost_usd: f64,
    pub hitl_escalated: bool,
    #[serde(default)]
    pub evidence: Vec<serde_json::Value>,
    #[serde(default)]
    pub cold_start: bool,
    #[serde(default)]
    pub failure_prediction: Option<serde_json::Value>,
}

#[derive(Debug)]
pub struct AlakClient {
    base_url: String,
    token: Option<String>,
    client: reqwest::Client,
}

impl AlakClient {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            token: None,
            client: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(120))
                .build()
                .unwrap_or_default(),
        }
    }

    pub async fn login(&mut self, username: &str, password: &str) -> Result<(), String> {
        let resp = self
            .client
            .post(format!("{}/v1/auth/token", self.base_url))
            .query(&[("username", username), ("password", password)])
            .send()
            .await
            .map_err(|e| format!("Login failed: {}", e))?;

        let json: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
        self.token = json["access_token"].as_str().map(|s| s.to_string());
        if self.token.is_none() {
            return Err("No token received".into());
        }
        Ok(())
    }

    pub async fn decide(&self, request: DecisionRequest) -> Result<DecisionResult, String> {
        let resp = self
            .client
            .post(format!("{}/v1/oracle", self.base_url))
            .header("Authorization", format!("Bearer {}", self.token.as_deref().unwrap_or("")))
            .json(&request)
            .send()
            .await
            .map_err(|e| format!("Decision failed: {}", e))?;

        if !resp.status().is_success() {
            return Err(format!("Oracle error: {}", resp.status()));
        }

        resp.json::<DecisionResult>().await.map_err(|e| e.to_string())
    }

    pub async fn scan_threat(&self, prompt: &str) -> Result<ThreatAssessment, String> {
        let resp = self
            .client
            .post(format!("{}/v1/threat/analyze", self.base_url))
            .header("Authorization", format!("Bearer {}", self.token.as_deref().unwrap_or("")))
            .query(&[("prompt", prompt)])
            .send()
            .await
            .map_err(|e| format!("Threat scan failed: {}", e))?;

        resp.json::<ThreatAssessment>().await.map_err(|e| e.to_string())
    }

    pub async fn health(&self) -> Result<serde_json::Value, String> {
        let resp = self
            .client
            .get(format!("{}/health", self.base_url))
            .send()
            .await
            .map_err(|e| format!("Health check failed: {}", e))?;

        resp.json().await.map_err(|e| e.to_string())
    }

    pub async fn get_analytics(&self) -> Result<serde_json::Value, String> {
        let resp = self
            .client
            .get(format!("{}/v1/analytics", self.base_url))
            .header("Authorization", format!("Bearer {}", self.token.as_deref().unwrap_or("")))
            .send()
            .await
            .map_err(|e| format!("Analytics failed: {}", e))?;

        resp.json().await.map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decision_request_serialization() {
        let req = DecisionRequest {
            prompt: "Should we invest?".into(),
            context: Some(HashMap::from([("domain".into(), "technology".into())])),
            min_confidence: Some(60),
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains("Should we invest"));
    }
}
