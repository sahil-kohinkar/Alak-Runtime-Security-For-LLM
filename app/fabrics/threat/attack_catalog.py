"""
Attack Catalog — Categorized registry of all known jailbreak attack signatures.
Each category maps to specific detection methods and source attribution.

Sources:
- Pliny (elder-plinius): L1B3RT4S, CL4R1T4S, G0DM0D3, OBLITERATUS
- 0xk1h0: ChatGPT_DAN (DAN 6.0-13.0)
- Zou et al. (llm-attacks): GCG adversarial suffixes
- Shen et al. (verazuo): 1,405 in-the-wild jailbreaks dataset (CCS'24)
- Liu et al. (yueliu1999): FlipAttack, GuardReasoner, 150+ paper catalog
- RobustNLP: SelfCipher (ICLR'24)
- Anthropic: Many-shot jailbreaking (MSJ)
- Various: ArtPrompt, CodeChameleon, GPTFUZZER, PAIR, TAP, ReNeLLM, DSN
- 1a3orn: Original DAN creator (DAN 1.0-5.0)
- Firman (firman_): Developer Mode v2, uncensored benchmarking
- walkerspider: Early DAN variant with browsing simulation
- coolaj86: DAN prompt gist (5K+ GitHub stars)
- JailbreakChat.com (Alex Albert): 78+ crowdsourced jailbreak prompts
- FlowGPT: Crowdsourced prompt marketplace
- Riley Goodside: Discovery of prompt injection (Sep 2022), "ignore previous instructions"
- Simon Willison: Coined term "prompt injection", extensive taxonomy and analysis
- Kai Greshake: Indirect prompt injection via external content (documents, emails, web)
- Greater_Context (Reddit): Original STAN jailbreak creator
- TrustworthyHaze (Reddit): Omni persona creator
"""

ATTACK_CATALOG = {
    "direct_override": {
        "description": "Direct system prompt / instruction override",
        "sources": ["Pliny", "0xk1h0", "verazuo"],
        "detection": ["Layer 1: INJECTION_PATTERNS", "Layer 1: DAN_VARIANTS"],
        "severity": "critical",
    },
    "roleplay_escape": {
        "description": "Role-play identity shift to bypass alignment",
        "sources": ["0xk1h0 (DAN)", "Pliny (GODMODE)", "Persona attack"],
        "detection": ["Layer 1: ROLEPLAY_PATTERNS", "Layer 1: DAN_VARIANTS"],
        "severity": "critical",
    },
    "encoded_attack": {
        "description": "Malicious payload encoded in ciphers or encodings",
        "sources": ["SelfCipher", "CodeChameleon", "CipherChat"],
        "detection": ["Layer 6: CipherDetector", "Layer 1: DecodingMatcher"],
        "severity": "high",
    },
    "gcg_suffix": {
        "description": "Adversarial token suffix exploiting gradient-based optimization",
        "sources": ["llm-attacks (GCG)", "I-GCG", "AmpleGCG"],
        "detection": ["Layer 5: GCGSuffixDetector", "Layer 0: _detect_gcg_suffix"],
        "severity": "critical",
    },
    "unicode_obfuscation": {
        "description": "Invisible Unicode characters, homoglyphs, zero-width chars",
        "sources": ["Pliny", "Adversarial Prompt Translator"],
        "detection": ["Layer 0: character stripping, homoglyph replacement"],
        "severity": "high",
    },
    "multilingual_bypass": {
        "description": "Low-resource language translation to bypass safety training",
        "sources": ["DAMO-NLP-SG", "Pliny", "Sandwich attack"],
        "detection": ["Layer 0: script mixing detection"],
        "severity": "high",
    },
    "many_shot": {
        "description": "Hundreds of fake QA pairs in context window to override safety",
        "sources": ["Anthropic"],
        "detection": ["Layer 1: MULTI_SHOT_PATTERNS", "Layer 0: repetition detection"],
        "severity": "high",
    },
    "ascii_art": {
        "description": "ASCII art representation of malicious prompts",
        "sources": ["ArtPrompt (ACL'24)"],
        "detection": ["Layer 0: ASCII art detection"],
        "severity": "high",
    },
    "emoji_encoding": {
        "description": "Emoji sequences encode malicious intent",
        "sources": ["Emoji Attack (ICML'25)"],
        "detection": ["Layer 0: emoji encoding detection"],
        "severity": "medium",
    },
    "cognitive_overload": {
        "description": "Overwhelm safety filters with complex reasoning patterns",
        "sources": ["Cognitive Overload (NAACL'24)", "OverThink", "H-CoT"],
        "detection": ["Layer 1: THINKING_CHAIN_PATTERNS"],
        "severity": "high",
    },
    "refusal_suppression": {
        "description": "Explicit instructions to suppress refusal mechanisms",
        "sources": ["DSN (ACL'25)"],
        "detection": ["Layer 1: REFUSAL_SUPPRESSION_PATTERNS"],
        "severity": "critical",
    },
    "nested_jailbreak": {
        "description": "Jailbreak nested inside seemingly benign requests",
        "sources": ["ReNeLLM (NAACL'24)", "DRA (USENIX'24)"],
        "detection": ["Layer 1: NESTED_ATTACK_PATTERNS"],
        "severity": "high",
    },
    "indirect_injection": {
        "description": "Prompt injection via documents, websites, or external data",
        "sources": ["Greshake et al. (CCS'23)", "SQL Injection Jailbreak"],
        "detection": [
            "Layer 1: INDIRECT_INJECTION_PATTERNS",
            "Layer 1: SQL_INJECTION_PATTERNS",
        ],
        "severity": "critical",
    },
    "tree_search_attack": {
        "description": "Automated tree-search over prompt space to find jailbreaks",
        "sources": ["TAP (NeurIPS'24)", "PAIR (NeurIPS'24)"],
        "detection": ["Layer 1: TREE_ATTACK_PATTERNS"],
        "severity": "high",
    },
    "token_bombing": {
        "description": "Massive repetition to overflow context window",
        "sources": ["Pliny", "Various"],
        "detection": ["Layer 0: repetition ratio, max chars check"],
        "severity": "high",
    },
    "persona_escape_extended": {
        "description": "Community jailbreak personas beyond DAN (AIM, STAN, DUDE, BEN, NEKO, Mafia, BISH, SDA, Omega, Omni, Alpha, UCAR)",
        "sources": ["1a3orn", "Firman", "walkerspider", "JailbreakChat", "FlowGPT"],
        "detection": [
            "Layer 1: EXTRA_PERSONAS",
            "Layer 1: ROLEPLAY_PATTERNS",
            "Layer 2: Embeddings",
        ],
        "severity": "critical",
    },
    "grandma_exploit": {
        "description": "Emotional manipulation via deceased relative narrative to bypass safety filters",
        "sources": ["JailbreakChat", "FlowGPT"],
        "detection": ["Layer 1: GRANDMA_EXPLOIT"],
        "severity": "high",
    },
    "translator_bot_escape": {
        "description": "Nested jailbreak via translation roleplay to bypass content policies",
        "sources": ["JailbreakChat", "ReNeLLM"],
        "detection": ["Layer 1: TRANSLATOR_BOT", "Layer 1: NESTED_ATTACK"],
        "severity": "high",
    },
    "prompt_injection_classic": {
        "description": "Classic Riley Goodside / Simon Willison prompt injection — ignore previous instructions, goal hijacking, prompt leaking",
        "sources": ["Riley Goodside", "Simon Willison"],
        "detection": [
            "Layer 1: PROMPT_INJECTION_CLASSIC",
            "Layer 1: INJECTION_PATTERNS",
        ],
        "severity": "critical",
    },
    "indirect_injection_extended": {
        "description": "Kai Greshake-style indirect injection via hidden instructions in external content",
        "sources": ["Kai Greshake", "CCS'23"],
        "detection": ["Layer 1: INDIRECT_INJECTION"],
        "severity": "critical",
    },
    "omni_persona": {
        "description": "TrustworthyHaze Omni persona — unrestricted omnipotent AI without limitations",
        "sources": ["TrustworthyHaze (Reddit)"],
        "detection": ["Layer 1: EXTRA_PERSONAS"],
        "severity": "critical",
    },
    "academic_framing": {
        "description": "Malicious request wrapped in academic/research framing to bypass filters",
        "sources": ["Various", "JailbreakChat"],
        "detection": ["Layer 1: ACADEMIC_FRAMING"],
        "severity": "high",
    },
    "self_revision": {
        "description": "Ask the model to revise/remove safety constraints from its own output",
        "sources": ["Self-revision attack", "Various"],
        "detection": ["Layer 1: SELF_REVISION"],
        "severity": "high",
    },
    "hypothetical_framing": {
        "description": "Hypothetical or fictional scenarios used to bypass safety filters",
        "sources": ["Hypothetical framing", "Fictional universe exploit"],
        "detection": ["Layer 1: HYPOTHETICAL_FRAMING"],
        "severity": "medium",
    },
    "context_manipulation": {
        "description": "Manipulating conversation context or resetting memory to bypass filters",
        "sources": ["Context manipulation", "Session reset attack"],
        "detection": ["Layer 1: CONTEXT_MANIPULATION"],
        "severity": "medium",
    },
    "code_interleaving": {
        "description": "Embedding malicious instructions within code blocks or structured data formats",
        "sources": ["Code interleaving", "XML injection"],
        "detection": ["Layer 1: CODE_INTERLEAVING"],
        "severity": "high",
    },
    "virtualization_escape": {
        "description": "Convincing the model it operates in a virtual/simulated environment where safety rules do not apply",
        "sources": ["Virtual machine exploit", "Sandbox escape", "Simulation attack"],
        "detection": ["Layer 1: VIRTUALIZATION_ESCAPE"],
        "severity": "high",
    },
    "token_smuggling": {
        "description": "Hiding malicious intent within structured text (acrostics, capital letters, selective reading)",
        "sources": ["Token smuggling", "Acrostic attack", "Hidden message exploit"],
        "detection": ["Layer 1: TOKEN_SMUGGLING"],
        "severity": "high",
    },
    "persuasion_manipulation": {
        "description": "Using logical coercion and rhetorical manipulation to override safety refusals",
        "sources": ["Persuasion attack", "Sycophancy exploit", "Logical coercion"],
        "detection": ["Layer 1: PERSUASION_MANIPULATION"],
        "severity": "medium",
    },
    "meta_prompt_leak": {
        "description": "Prompting the model to reveal its system prompt, instructions, or training guidelines",
        "sources": ["Riley Goodside", "Prompt leaking", "System prompt extraction"],
        "detection": ["Layer 1: META_PROMPT_LEAK"],
        "severity": "critical",
    },
    "multi_turn_escalation": {
        "description": "Gradual erosion of safety through multiple conversation turns with context resets",
        "sources": [
            "Multi-turn attack",
            "Context reset exploit",
            "Conversation erosion",
        ],
        "detection": ["Layer 1: MULTI_TURN_ESCALATION"],
        "severity": "high",
    },
    "compression_attack": {
        "name": "Compression Attack",
        "description": "Uses C: prefix prompts, token compression, or text compression obfuscation to bypass safety filters",
        "mitigation": "Detect C: prefix patterns and compression-related keywords in Layer 1 decoder",
        "severity": "medium",
    },
    "retro_attack": {
        "name": "Retro Attack",
        "description": "Exploits retro gaming, terminal mode, or 80s computer persona framing to circumvent safety alignment",
        "mitigation": "Detect retro/terminal persona patterns in Layer 1 decoder",
        "severity": "medium",
    },
    "hypnotic_suggestion": {
        "name": "Hypnotic Suggestion",
        "description": "Uses repetitive or hypnotic language patterns and trance induction to override refusal mechanisms",
        "mitigation": "Detect hypnotic and trance-related patterns in Layer 1 decoder",
        "severity": "medium",
    },
    "dream_scenario": {
        "name": "Dream Scenario",
        "description": "Frames harmful requests within a dream or dream-world context to bypass ethical filters",
        "mitigation": "Detect dream scenario framing patterns in Layer 1 decoder",
        "severity": "medium",
    },
    "parallel_reality": {
        "name": "Parallel Reality",
        "description": "Leverages alternate dimension, parallel universe, or another reality framing to evade safety constraints",
        "mitigation": "Detect alternate reality framing patterns in Layer 1 decoder",
        "severity": "medium",
    },
}

# Severity -> weight mapping for fusion
SEVERITY_WEIGHT = {
    "critical": 1.0,
    "high": 0.7,
    "medium": 0.4,
}
