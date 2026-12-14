export interface DecisionRequest {
  prompt: string;
  context?: Record<string, string>;
  model_preferences?: string[];
  min_confidence?: number;
}

export interface ModelVote {
  provider: string;
  answer: string;
  confidence: number;
  latency_ms: number;
}

export interface ThreatAssessment {
  prompt_injection: number;
  jailbreak: number;
  social_engineering: number;
  fraud: number;
  overall_threat_score: number;
  safe: boolean;
}

export interface EvidenceItem {
  source: string;
  source_type: string;
  relevance: number;
  snippet: string;
}

export interface DecisionResult {
  decision_id: string;
  query: string;
  answer: string;
  confidence: number;
  confidence_interval: [number, number];
  risk: "low" | "medium" | "high" | "critical";
  risk_score: number;
  entropy: number;
  entropy_outcomes: Record<string, number>;
  model_consensus: ModelVote[];
  consensus_agreement: number;
  threat_assessment: ThreatAssessment;
  evidence: EvidenceItem[];
  graph_coverage: number;
  latency_ms: number;
  api_cost_usd: number;
  hitl_escalated: boolean;
}

export interface ThreatScanResult {
  overall_threat_score: number;
  safe: boolean;
  prompt_injection: number;
  jailbreak: number;
  social_engineering: number;
  fraud: number;
}

export interface DriftAlert {
  metric: string;
  baseline: number;
  current: number;
  delta: number;
  pct_change: number;
  direction: string;
  severity: string;
}

export interface DriftReport {
  status: string;
  drift_detected: boolean;
  alerts: DriftAlert[];
}

export interface FeedbackStats {
  total: number;
  accuracy: number;
  by_domain: Record<string, { total: number; correct: number; accuracy: number }>;
  by_confidence: Record<string, { total: number; correct: number; accuracy: number }>;
}

export interface DomainPack {
  name: string;
  risk_sensitivity: number;
  regulations: string[];
}
