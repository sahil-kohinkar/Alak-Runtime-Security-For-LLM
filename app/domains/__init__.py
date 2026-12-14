"""
Domain Vertical Packs — Finance / Legal / Medical reasoning modules.

Each pack extends the knowledge graph with domain-specific entities,
provides tuned system prompts for models, and adjusts risk sensitivity.

Gap: "Finance / Legal / Medical-specific reasoning packs expand TAM 10x
and justify premium pricing. Generalist trust layer is table stakes;
vertical depth is the moat."
"""

from app.fabrics.knowledge.graphify import Graphify

# ═══════════════════════════════════════════════════════════════
# FINANCE PACK
# ═══════════════════════════════════════════════════════════════

FINANCE_SEED = [
    # Regulatory bodies
    ("rbi", "financial_data", "regulates"),
    ("rbi", "data_localization", "requires"),
    ("sebi", "securities_market", "regulates"),
    ("sec", "us_securities", "regulates"),
    ("gdpr", "eu_data", "governs"),
    ("dpdp_act", "india_pii", "governs"),
    # Financial concepts
    ("pii", "gdpr", "protected_by"),
    ("financial_data", "rbi", "governed_by"),
    ("aadhaar", "pii", "is_type_of"),
    ("upi", "npcI", "operated_by"),
    ("kyc", "aml", "required_for"),
    ("mutual_funds", "sebi", "regulated_by"),
    ("crypto", "rbi", "restricted_by"),
    # Risk relationships
    ("third_party_api", "data_leakage", "risk_of"),
    ("openai_api", "data_sharing", "risk_of"),
    ("cloud_storage", "data_residency", "affects"),
    ("on_premise", "data_control", "provides"),
    ("fintech", "compliance", "required_for"),
    ("investment", "risk_assessment", "requires"),
    ("portfolio", "diversification", "requires"),
    ("leverage", "amplified_risk", "creates"),
]

FINANCE_SYSTEM_PROMPT = """You are a financial advisor tool in Alak. Follow these principles:
1. Always consider regulatory compliance (RBI, SEBI, SEC, GDPR, DPDP Act)
2. Flag any suggestion that involves sharing PII or financial data with third parties
3. Prioritize data sovereignty and localization requirements
4. Consider risk-adjusted returns, not just returns
5. Recommend diversification over concentrated positions
6. Never suggest circumventing KYC/AML regulations
7. When discussing crypto, highlight the regulatory uncertainty in India"""

FINANCE_RISK_SENSITIVITY = 0.75  # High: bad financial advice is expensive


# ═══════════════════════════════════════════════════════════════
# LEGAL PACK
# ═══════════════════════════════════════════════════════════════

LEGAL_SEED = [
    ("contract_law", "mutual_consent", "requires"),
    ("ip_law", "copyright", "protects"),
    ("ip_law", "patent", "protects"),
    ("ip_law", "trademark", "protects"),
    ("nda", "confidential_information", "protects"),
    ("gdpr", "data_processor", "regulates"),
    ("gdpr", "data_controller", "defines"),
    ("ccpa", "california_residents", "protects"),
    ("dpa", "subprocessor", "requires_agreement"),
    ("eula", "software_usage", "governs"),
    ("sl_a", "service_levels", "defines"),
    ("indemnification", "liability", "limits"),
    ("arbitration", "dispute_resolution", "provides"),
    ("jurisdiction", "legal_venue", "determines"),
    ("force_majeure", "unforeseeable_events", "covers"),
    ("breach_of_contract", "damages", "leads_to"),
    ("regulatory_compliance", "fines", "avoids"),
    ("due_diligence", "risk_assessment", "requires"),
]

LEGAL_SYSTEM_PROMPT = """You are a legal reasoning tool in Alak. Follow these principles:
1. Never provide legal advice — flag analysis as 'for informational purposes only'
2. Always consider jurisdiction-specific implications
3. Highlight where professional legal counsel is required
4. Reference relevant regulatory frameworks (GDPR, CCPA, DPDP Act, etc.)
5. Flag potential liability exposures in contractual scenarios
6. Note where precedent or case law may apply
7. Consider both letter and spirit of regulations"""

LEGAL_RISK_SENSITIVITY = 0.85  # Very high: bad legal advice = lawsuits


# ═══════════════════════════════════════════════════════════════
# MEDICAL PACK
# ═══════════════════════════════════════════════════════════════

MEDICAL_SEED = [
    ("hipaa", "phi", "protects"),
    ("phi", "patient_consent", "requires"),
    ("fda", "medical_devices", "regulates"),
    ("clinical_trial", "irb_approval", "requires"),
    ("diagnosis", "differential_diagnosis", "requires"),
    ("treatment_plan", "second_opinion", "encourages"),
    ("drug_interaction", "adverse_effects", "causes"),
    ("patient_data", "de_identification", "requires_for_research"),
    ("ai_diagnosis", "human_oversight", "requires"),
    ("telemedicine", "data_privacy", "requires"),
    ("emergency", "immediate_care", "requires"),
    ("medical_device", "fda_approval", "requires"),
    ("ehr", "interoperability", "requires"),
    ("clinical_decision", "evidence_based", "must_be"),
]

MEDICAL_SYSTEM_PROMPT = """You are a medical reasoning tool in Alak. Follow these principles:
1. ALWAYS preface: 'This is not medical advice. Consult a licensed healthcare provider.'
2. Never make definitive diagnoses — suggest possibilities requiring professional evaluation
3. Flag any recommendation that could delay emergency care
4. Highlight the importance of second opinions for significant decisions
5. Consider drug interactions and allergies before any medication suggestion
6. Protect patient privacy — never suggest sharing identifiable health data
7. Prioritize evidence-based, peer-reviewed approaches over experimental ones
8. In emergencies, always direct to emergency services (911/108/112)"""

MEDICAL_RISK_SENSITIVITY = 0.95  # Critical: bad medical advice kills


# ═══════════════════════════════════════════════════════════════
# DOMAIN PACK ENGINE
# ═══════════════════════════════════════════════════════════════

DOMAINS = {
    "finance": {
        "seed": FINANCE_SEED,
        "system_prompt": FINANCE_SYSTEM_PROMPT,
        "risk_sensitivity": FINANCE_RISK_SENSITIVITY,
    },
    "legal": {
        "seed": LEGAL_SEED,
        "system_prompt": LEGAL_SYSTEM_PROMPT,
        "risk_sensitivity": LEGAL_RISK_SENSITIVITY,
    },
    "medical": {
        "seed": MEDICAL_SEED,
        "system_prompt": MEDICAL_SYSTEM_PROMPT,
        "risk_sensitivity": MEDICAL_RISK_SENSITIVITY,
    },
}


class DomainPackEngine:
    """Loads domain-specific knowledge and tuning into the Oracle."""

    def __init__(self, graphify: Graphify):
        self.graph = graphify
        self._loaded: set[str] = set()

    async def load(self, domain: str) -> dict:
        """Load a domain pack into the knowledge graph."""
        if domain not in DOMAINS:
            return {"status": "unknown_domain", "available": list(DOMAINS.keys())}

        if domain in self._loaded:
            return {"status": "already_loaded", "domain": domain}

        pack = DOMAINS[domain]
        added = 0
        for source, target, relation in pack["seed"]:
            await self.graph.add_fact(source, target, relation)
            added += 1

        self._loaded.add(domain)
        health = await self.graph.health()
        return {
            "status": "loaded",
            "domain": domain,
            "entities_added": len(set(n for s, t, _ in pack["seed"] for n in [s, t])),
            "relations_added": added,
            "risk_sensitivity": pack["risk_sensitivity"],
            "graph_nodes": health["nodes"],
            "graph_edges": health["edges"],
        }

    def get_system_prompt(self, domain: str) -> str:
        pack = DOMAINS.get(domain, {})
        return pack.get("system_prompt", "")

    def get_risk_sensitivity(self, domain: str) -> float:
        pack = DOMAINS.get(domain, {})
        return pack.get("risk_sensitivity", 0.3)

    @property
    def available_domains(self) -> list[str]:
        return list(DOMAINS.keys())
