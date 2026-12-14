import {
  DecisionRequest,
  DecisionResult,
  ThreatScanResult,
  DriftReport,
  FeedbackStats,
  DomainPack,
} from "./types";

export class AlakClient {
  private baseUrl: string;
  private token: string | null = null;
  private ws: WebSocket | null = null;

  constructor(baseUrl: string = "http://localhost:8000") {
    this.baseUrl = baseUrl.replace(/\/$/, "");
  }

  private headers(): Record<string, string> {
    const h: Record<string, string> = { "Content-Type": "application/json" };
    if (this.token) h["Authorization"] = `Bearer ${this.token}`;
    return h;
  }

  async login(username: string = "admin", password: string = "change-me-in-production"): Promise<void> {
    const r = await fetch(`${this.baseUrl}/v1/auth/token?username=${username}&password=${password}`, { method: "POST" });
    if (!r.ok) throw new Error("Login failed");
    this.token = (await r.json()).access_token;
  }

  async decide(request: DecisionRequest): Promise<DecisionResult> {
    const r = await fetch(`${this.baseUrl}/v1/oracle`, {
      method: "POST",
      headers: this.headers(),
      body: JSON.stringify({
        prompt: request.prompt,
        context: request.context || {},
        min_confidence: request.min_confidence || 60,
      }),
    });
    if (!r.ok) throw new Error(`Oracle request failed: ${r.status}`);
    return r.json();
  }

  /**
   * Stream decision progress via WebSocket.
   * Each model vote is emitted as it completes.
   */
  async decideStream(
    request: DecisionRequest,
    onProgress: (event: { type: string; data: any }) => void
  ): Promise<DecisionResult> {
    return new Promise((resolve, reject) => {
      const wsUrl = this.baseUrl.replace("http", "ws") + "/ws/oracle";
      const ws = new WebSocket(wsUrl);

      ws.onopen = () => {
        ws.send(JSON.stringify({
          type: "oracle_request",
          token: this.token,
          prompt: request.prompt,
          context: request.context || {},
        }));
      };

      let finalResult: DecisionResult | null = null;

      ws.onmessage = (event) => {
        const msg = JSON.parse(event.data);
        switch (msg.type) {
          case "progress":
            onProgress({ type: msg.step, data: msg.data });
            break;
          case "result":
            finalResult = msg.data;
            break;
          case "error":
            reject(new Error(msg.message));
            ws.close();
            break;
        }
      };

      ws.onclose = () => {
        if (finalResult) resolve(finalResult);
        else reject(new Error("Connection closed without result"));
      };

      ws.onerror = (err) => reject(err);
    });
  }

  async scanThreat(prompt: string): Promise<ThreatScanResult> {
    const r = await fetch(`${this.baseUrl}/v1/threat/analyze?prompt=${encodeURIComponent(prompt)}`, {
      method: "POST",
      headers: this.headers(),
    });
    if (!r.ok) throw new Error(`Threat scan failed: ${r.status}`);
    return r.json();
  }

  async checkDrift(): Promise<DriftReport> {
    const r = await fetch(`${this.baseUrl}/v1/drift/check`, { headers: this.headers() });
    return r.json();
  }

  async getFeedbackStats(): Promise<FeedbackStats> {
    const r = await fetch(`${this.baseUrl}/v1/feedback/stats`, { headers: this.headers() });
    return r.json();
  }

  async submitFeedback(decisionId: string, wasCorrect: boolean, domain?: string, notes?: string): Promise<void> {
    const params = new URLSearchParams({ decision_id: decisionId, was_correct: String(wasCorrect) });
    if (domain) params.set("domain", domain);
    if (notes) params.set("notes", notes);
    await fetch(`${this.baseUrl}/v1/feedback?${params}`, { method: "POST", headers: this.headers() });
  }

  async loadDomain(domain: string): Promise<{ status: string }> {
    const r = await fetch(`${this.baseUrl}/v1/domains/load?domain=${domain}`, {
      method: "POST",
      headers: this.headers(),
    });
    return r.json();
  }

  async listDomains(): Promise<{ domains: DomainPack[] }> {
    const r = await fetch(`${this.baseUrl}/v1/domains/list`, { headers: this.headers() });
    return r.json();
  }

  async searchGraph(query: string): Promise<any> {
    const r = await fetch(`${this.baseUrl}/v1/graph/search?query=${encodeURIComponent(query)}`, {
      method: "POST",
      headers: this.headers(),
    });
    return r.json();
  }

  async getCostStats(): Promise<any> {
    const r = await fetch(`${this.baseUrl}/v1/cost/stats`, { headers: this.headers() });
    return r.json();
  }
}
