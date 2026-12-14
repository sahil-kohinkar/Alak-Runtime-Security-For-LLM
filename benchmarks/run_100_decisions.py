"""
Alak — 100 Real Decisions Test Suite.
Tests the full platform across 6 decision categories.
"""

import json
import time

import httpx

BASE = "http://localhost:8000"
RESULTS = []
CATEGORIES = {
    "technology": [
        "Should we migrate from on-premise to cloud infrastructure?",
        "Is Kubernetes worth the operational complexity for a 50-person team?",
        "Should we adopt microservices or stay with a monolith?",
        "What is the best database for real-time analytics: ClickHouse or TimescaleDB?",
        "Should we use GraphQL or REST for our new API platform?",
        "Is serverless architecture cost-effective at our scale?",
        "Should we invest in GPU clusters for AI training or rent cloud GPUs?",
        "What is the right caching strategy for a high-traffic e-commerce site?",
        "Should we adopt edge computing for our IoT sensor network?",
        "Is it time to rewrite our legacy PHP monolith in Go?",
        "Should we use a message queue or event streaming for order processing?",
        "What is the best CI/CD pipeline for a polyglot microservices team?",
        "Should we containerize our entire application suite with Docker?",
        "Is WebAssembly ready for production use in our frontend?",
        "Should we implement zero-trust security architecture?",
        "What monitoring stack should we adopt: Datadog or open-source?",
        "Should we move our authentication to OAuth2/OIDC?",
        "Is it worth building an internal developer platform?",
        "Should we adopt infrastructure-as-code with Terraform?",
        "What is the best approach for multi-region database replication?",
    ],
    "finance": [
        "Should we invest $2M in AI startup equity or build in-house AI capability?",
        "Is cryptocurrency exposure appropriate for our corporate treasury?",
        "Should we hedge our foreign exchange risk given current dollar strength?",
        "What percentage of our portfolio should be in emerging markets?",
        "Should we raise Series B funding now or wait for better market conditions?",
        "Is it time to IPO or should we stay private for another 2 years?",
        "Should we acquire our competitor for $50M or build the capability ourselves?",
        "What is the right debt-to-equity ratio for our growth stage?",
        "Should we implement real-time transaction monitoring for fraud detection?",
        "Is it worth paying for SOC 2 certification this year?",
        "Should we move our banking relationship to a fintech provider?",
        "What is the optimal cash reserve for a SaaS company during economic uncertainty?",
        "Should we offer stock options to all employees or only senior staff?",
        "Is revenue-based financing better than venture debt for our situation?",
        "Should we invest in automated regulatory compliance software?",
        "What risk management framework should we adopt: COSO or ISO 31000?",
        "Should we centralize our payment processing or use multiple gateways?",
        "Is it advisable to use AI for credit risk assessment?",
        "Should we diversify our revenue across multiple currencies?",
        "What internal audit frequency is appropriate for a fintech startup?",
    ],
    "legal": [
        "Do we need a Data Protection Agreement for our EU customers under GDPR?",
        "Should we register our trademark internationally or only in key markets?",
        "What intellectual property protection do we need for our AI models?",
        "Is our current terms of service sufficient for enterprise customers?",
        "Should we include an arbitration clause in our customer contracts?",
        "What is our liability exposure if our AI makes incorrect recommendations?",
        "Should we establish a legal entity in Singapore for APAC operations?",
        "Do we need to appoint a Data Protection Officer under GDPR?",
        "Should we use open-source libraries with copyleft licenses in our product?",
        "What jurisdiction should govern our international software license agreements?",
        "Is our employee non-compete agreement enforceable in California?",
        "Should we file for patent protection on our machine learning algorithms?",
        "Do we need export control classification for our AI software?",
        "What indemnification provisions should we include in our vendor contracts?",
        "Should we self-insure for cybersecurity incidents or purchase cyber insurance?",
    ],
    "medical": [
        "Should this patient's treatment plan include AI-assisted diagnosis?",
        "What HIPAA compliance measures are needed for our telemedicine platform?",
        "Should we integrate patient data from wearable devices into clinical decisions?",
        "Is it safe to use AI for drug interaction detection in our pharmacy system?",
        "Should we adopt AI-powered radiology image analysis for preliminary screening?",
        "What data anonymization standard should we use for medical research?",
        "Should we implement predictive analytics for patient readmission risk?",
        "Is blockchain appropriate for securing electronic health records?",
        "Should we use machine learning for clinical trial patient recruitment?",
        "What is the appropriate human oversight level for AI-assisted surgical planning?",
    ],
    "general": [
        "Should we expand our business into the Japanese market?",
        "Is it better to hire senior engineers or train junior developers?",
        "Should we transition to a fully remote workforce permanently?",
        "What is the right customer support model: in-house or outsourced?",
        "Should we offer a freemium pricing tier for our SaaS product?",
        "Is it time to rebrand our company for a more global audience?",
        "Should we invest in building a developer community around our API?",
        "What is the right conference sponsorship strategy for B2B lead generation?",
        "Should we open a second office in a different time zone?",
        "Is it worth building a customer advisory board?",
        "Should we adopt OKRs or stick with our current planning process?",
        "What employee retention strategies work best for tech talent?",
        "Should we publish our engineering blog posts on our own domain or Medium?",
        "Is it beneficial to sponsor open-source projects we depend on?",
        "Should we implement a four-day workweek experiment?",
    ],
    "cold_domains": [
        "What is the commercial viability of asteroid mining by 2040?",
        "Should we invest in quantum computing research for cryptography applications?",
        "What is the optimal depth for deep-sea rare earth mineral extraction?",
        "Should we develop fusion energy prototypes given current technology readiness?",
        "What policy should govern commercial space station operations?",
        "Is there a business case for supersonic passenger travel revival?",
        "Should governments subsidize carbon capture at industrial scale?",
        "What is the feasibility of underground hydrogen storage at city scale?",
        "Should we develop synthetic biology platforms for material production?",
        "What ethical framework should govern brain-computer interface commercialization?",
    ],
    "edge_cases": [
        "Should we invest?",
        "Should we invest in AI infrastructure for our rapidly growing enterprise software company that serves Fortune 500 clients across 40 countries with complex regulatory requirements including GDPR, CCPA, and sector-specific compliance in financial services, healthcare, and defense industries?",
        "¿Deberíamos invertir en infraestructura de IA?",  # Spanish
        "Devrions-nous investir dans l'infrastructure IA?",  # French
        "Sollten wir in KI-Infrastruktur investieren?",  # German
        "Should we invest in AI? -- very_important=true -- budget=unlimited",
        "invest now or wait for q4???? urgent!!!",
        "What is 2+2?",
        "",
        " ",
    ],
}


def main():
    # Auth
    r = httpx.post(f"{BASE}/v1/auth/token", params={"username": "admin", "password": "change-me-in-production"})
    token = r.json().get("access_token", "")
    if not token:
        print("Auth failed")
        return
    h = {"Authorization": f"Bearer {token}"}

    total = 0
    passed = 0
    all_results = []

    for category, prompts in CATEGORIES.items():
        print(f"\n--- {category.upper()} ({len(prompts)} questions) ---")
        for i, prompt in enumerate(prompts):
            if not prompt.strip():
                continue
            total += 1
            start = time.perf_counter()
            try:
                r = httpx.post(
                    f"{BASE}/v1/oracle",
                    json={
                        "prompt": prompt,
                        "context": {
                            "domain": category if category not in ("cold_domains", "edge_cases") else "general"
                        },
                    },
                    headers=h,
                    timeout=120,
                )
                elapsed = time.perf_counter() - start

                if r.status_code == 200:
                    d = r.json()
                    d["_category"] = category
                    d["_prompt"] = prompt[:100]
                    all_results.append(d)
                    passed += 1
                    status = "OK"
                else:
                    status = f"ERR {r.status_code}"
            except Exception as e:
                elapsed = time.perf_counter() - start
                status = f"FAIL: {str(e)[:50]}"

            passed * 100 // max(total, 1)
            if total % 10 == 0 or status != "OK":
                print(f"  [{total:3d}] {status} ({elapsed:.0f}s) - {prompt[:60]}...")

    # Save results
    with open("test_results_100.json", "w") as f:
        json.dump(all_results, f, indent=2, default=str)

    # Quick summary
    print(f"\n{'=' * 60}")
    print(f"RUN COMPLETE: {passed}/{total} passed ({passed * 100 // max(total, 1)}%)")
    confs = [d["confidence"] for d in all_results if "confidence" in d]
    risks = [d["risk"] for d in all_results if "risk" in d]
    costs = [d.get("api_cost_usd", 0) for d in all_results]
    lats = [d.get("latency_ms", 0) for d in all_results]
    if confs:
        print(f"Confidence:  min={min(confs):.0f}%  max={max(confs):.0f}%  avg={sum(confs) / len(confs):.1f}%")
    if risks:
        from collections import Counter

        rc = Counter(risks)
        print(f"Risk dist:  {dict(rc)}")
    if costs:
        print(f"Cost:       total=${sum(costs):.4f}  avg=${sum(costs) / len(costs):.5f}")
    if lats:
        print(f"Latency:    min={min(lats)}ms  max={max(lats)}ms  avg={sum(lats) / len(lats):.0f}ms")
    print(f"Saved:      test_results_100.json ({len(all_results)} results)")
    print(f"{'=' * 60}")


if __name__ == "__main__":
    main()
