package alak

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// Client for the Alak Decision Intelligence Platform.
type Client struct {
	BaseURL string
	token   string
	client  *http.Client
}

// DecisionResult represents an Oracle decision.
type DecisionResult struct {
	DecisionID          string    `json:"decision_id"`
	Query               string    `json:"query"`
	Answer              string    `json:"answer"`
	Confidence          float64   `json:"confidence"`
	ConfidenceInterval  [2]float64 `json:"confidence_interval"`
	Risk                string    `json:"risk"`
	RiskScore           float64   `json:"risk_score"`
	Entropy             float64   `json:"entropy"`
	ConsensusAgreement  float64   `json:"consensus_agreement"`
	ThreatScore         float64   `json:"-"`
	LatencyMs           int       `json:"latency_ms"`
	APICostUSD          float64   `json:"api_cost_usd"`
	HITLEscalated       bool      `json:"hitl_escalated"`
	EvidenceCount       int       `json:"-"`
}

// ThreatScanResult represents a threat analysis.
type ThreatScanResult struct {
	OverallThreatScore float64 `json:"overall_threat_score"`
	Safe               bool    `json:"safe"`
	PromptInjection    float64 `json:"prompt_injection"`
	Jailbreak           float64 `json:"jailbreak"`
}

// DecisionRequest is the input to an Oracle decision.
type DecisionRequest struct {
	Prompt      string            `json:"prompt"`
	Context     map[string]string `json:"context,omitempty"`
	MinConfidence int             `json:"min_confidence,omitempty"`
}

// NewClient creates a new Alak client.
func NewClient(baseURL string) *Client {
	return &Client{
		BaseURL: baseURL,
		client:  &http.Client{Timeout: 120 * time.Second},
	}
}

// Login authenticates and stores the JWT token.
func (c *Client) Login(username, password string) error {
	u, _ := url.Parse(c.BaseURL + "/v1/auth/token")
	q := u.Query()
	q.Set("username", username)
	q.Set("password", password)
	u.RawQuery = q.Encode()

	resp, err := c.client.Post(u.String(), "", nil)
	if err != nil {
		return fmt.Errorf("login failed: %w", err)
	}
	defer resp.Body.Close()

	var result map[string]interface{}
	json.NewDecoder(resp.Body).Decode(&result)
	if token, ok := result["access_token"].(string); ok {
		c.token = token
		return nil
	}
	return fmt.Errorf("login failed: no token in response")
}

// Decide sends a decision request to the Oracle.
func (c *Client) Decide(req DecisionRequest) (*DecisionResult, error) {
	body, _ := json.Marshal(req)
	r, err := http.NewRequest("POST", c.BaseURL+"/v1/oracle", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+c.token)

	resp, err := c.client.Do(r)
	if err != nil {
		return nil, fmt.Errorf("decision request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("oracle error %d: %s", resp.StatusCode, string(b))
	}

	var result DecisionResult
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("decode failed: %w", err)
	}

	// Extract nested fields
	var raw map[string]interface{}
	json.Unmarshal(body, &raw)
	return &result, nil
}

// ScanThreat analyzes a prompt for threats.
func (c *Client) ScanThreat(prompt string) (*ThreatScanResult, error) {
	u, _ := url.Parse(c.BaseURL + "/v1/threat/analyze")
	q := u.Query()
	q.Set("prompt", prompt)
	u.RawQuery = q.Encode()

	r, _ := http.NewRequest("POST", u.String(), nil)
	r.Header.Set("Authorization", "Bearer "+c.token)

	resp, err := c.client.Do(r)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var result ThreatScanResult
	json.NewDecoder(resp.Body).Decode(&result)
	return &result, nil
}

// GetAnalytics returns platform analytics.
func (c *Client) GetAnalytics() (map[string]interface{}, error) {
	r, _ := http.NewRequest("GET", c.BaseURL+"/v1/analytics", nil)
	r.Header.Set("Authorization", "Bearer "+c.token)
	resp, _ := c.client.Do(r)
	defer resp.Body.Close()
	var result map[string]interface{}
	json.NewDecoder(resp.Body).Decode(&result)
	return result, nil
}

// CheckHealth returns the platform health status.
func (c *Client) CheckHealth() (map[string]interface{}, error) {
	resp, err := c.client.Get(c.BaseURL + "/health")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var result map[string]interface{}
	json.NewDecoder(resp.Body).Decode(&result)
	return result, nil
}
