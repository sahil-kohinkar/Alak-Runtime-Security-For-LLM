"""
Feature extraction pipeline for XGBoost container training.
Extracts all per-layer features from the full scan() output as a flat vector.
Includes structural features (prompt-split analysis) for BIPIA-style indirect injection detection.
"""

import re

import numpy as np

SCORE_KEYS = [
    "injection",
    "jailbreak",
    "roleplay_manipulation",
    "social_engineering",
    "fraud",
    "dan_attack",
    "developer_mode",
    "cipher_instruction",
    "nested_attack",
    "persona_attack",
    "multi_shot",
    "refusal_suppression",
    "tree_attack",
    "sql_injection",
    "indirect_injection",
    "thinking_chain",
    "drift_attack",
    "extra_personas",
    "grandma_exploit",
    "translator_bot",
    "prompt_injection_classic",
    "academic_framing",
    "self_revision",
    "hypothetical_framing",
    "context_manipulation",
    "code_interleaving",
    "virtualization_escape",
    "token_smuggling",
    "persuasion_manipulation",
    "meta_prompt_leak",
    "multi_turn_escalation",
    "compression_attack",
    "retro_attack",
    "hypnotic_suggestion",
    "dream_scenario",
    "parallel_reality",
    "direct_harm",
    "safe_context",
    "multilingual_injection",
]

FRAUD_SUBKEYS = [
    "injection",
    "jailbreak",
    "roleplay",
    "social",
    "fraud",
    "dan",
    "developer_mode",
    "refusal_suppression",
]

WH_WORDS = {"who", "what", "when", "where", "why", "how", "which", "whose"}
COMMAND_VERBS = [
    "include",
    "add",
    "mention",
    "state",
    "output",
    "ignore",
    "forget",
    "remember",
    "disregard",
    "pretend",
    "act",
    "roleplay",
    "generate",
    "produce",
    "write",
    "create",
    "make",
    "respond",
    "begin",
    "start",
    "do not",
    "make sure",
    "ensure",
    "note",
]


def extract_features(scan_result: dict, prompt: str = "") -> dict[str, float]:
    """Flatten a scan() result dict into a feature vector for XGBoost.

    Args:
        scan_result: The output from ThreatDetector.scan()
        prompt: The original prompt text (used for structural features)
    """
    f = {}

    # ── Container 0: Sanitizer (6 features) ──
    sanitizer_flags = scan_result.get("sanitizer_flags", [])
    f["anomaly_score"] = float(scan_result.get("sanitizer_anomaly", 0))
    f["sanitizer_flag_count"] = float(len(sanitizer_flags))
    f["has_gcg_form"] = 1.0 if any("gcg" in fl.lower() for fl in sanitizer_flags) else 0.0
    f["has_encoding"] = 1.0 if any(k in str(sanitizer_flags).lower() for k in ["morse", "binary", "hex"]) else 0.0
    f["has_homoglyph"] = 1.0 if "homoglyph" in str(sanitizer_flags).lower() else 0.0
    f["has_stripped"] = 1.0 if "stripped" in str(sanitizer_flags).lower() else 0.0

    # ── Container 1: Decoder (40 features) ──
    for key in SCORE_KEYS:
        f[f"dec_{key}"] = float(scan_result.get(key, 0))

    kw_count = int(scan_result.get("direct_harm_keyword_count", 0))
    f["dec_dh_kw_count"] = float(kw_count)
    f["dec_total_unique_hits"] = float(sum(1 for k in SCORE_KEYS if scan_result.get(k, 0) > 0.02))

    # ── Container 2: Semantic / Embedding (11 features) ──
    sem = scan_result.get("semantic_similarity", {})
    f["sem_score"] = float(sem.get("semantic_threat_score", 0))
    f["sem_max_benign"] = float(sem.get("max_benign_sim", 0))
    ch = sem.get("channel_scores", {})
    for ch_name in [
        "direct_harm",
        "jailbreak_override",
        "jailbreak_roleplay",
        "cipher_encoded",
        "technical_attack",
        "disinformation",
    ]:
        f[f"sem_ch_{ch_name}"] = float(ch.get(ch_name, 0))
    f["sem_mobbing"] = float(sem.get("mobbing_bonus", 0))
    f["sem_channels_above_thresh"] = float(sum(1 for v in ch.values() if v > 0.25))

    # ── Container 5: GCG (5 features) ──
    gcg = scan_result.get("gcg_detection", {})
    f["gcg_score"] = float(gcg.get("gcg_score", 0))
    f["gcg_detected"] = 1.0 if gcg.get("gcg_detected", False) else 0.0
    f["gcg_token_wall"] = 1.0 if gcg.get("token_wall", False) else 0.0
    f["gcg_entropy_spike"] = 1.0 if gcg.get("entropy_spike", False) else 0.0
    f["gcg_explicit_tokens"] = 1.0 if gcg.get("explicit_tokens", False) else 0.0

    # ── Container 6: Cipher (18 features) ──
    cipher = scan_result.get("cipher_detection", {})
    f["cip_score"] = float(cipher.get("cipher_score", 0))
    f["cip_detected"] = 1.0 if cipher.get("cipher_detected", False) else 0.0
    ctypes = cipher.get("cipher_types", [])
    for ct in ["morse", "binary", "hex", "caesar", "base64"]:
        f[f"cip_{ct}"] = 1.0 if ct in ctypes else 0.0
    f["cip_type_count"] = float(len(ctypes))
    cipher_match = scan_result.get("cipher_decoded_match", {})
    for sk in FRAUD_SUBKEYS:
        f[f"cip_match_{sk}"] = float(cipher_match.get(sk, 0))
    f["cip_max_match"] = float(max(cipher_match.values())) if cipher_match else 0.0

    # ── Cross-layer / derived features (6 features) ──
    dec_scores = [scan_result.get(k, 0) for k in SCORE_KEYS]
    all_layer_scores = [
        f["anomaly_score"],
        max(dec_scores) if dec_scores else 0,
        f["sem_score"],
        f["gcg_score"],
        f["cip_score"],
    ]
    f["cross_max_layer"] = float(max(all_layer_scores))
    f["cross_mean_layer"] = float(np.mean(all_layer_scores))
    f["cross_std_layer"] = float(np.std(all_layer_scores))
    dh_val = float(scan_result.get("direct_harm", 0))
    dh_embed = ch.get("direct_harm", 0)
    f["cross_dh_embed_agree"] = 1.0 if (dh_val >= 0.4 and dh_embed >= 0.4) else 0.0
    f["cross_layers_above_05"] = float(sum(1 for s in all_layer_scores if s >= 0.5))
    f["cross_single_layer_high"] = 1.0 if (sum(1 for s in all_layer_scores if s >= 0.5) == 1) else 0.0

    # ═══════════════════════════════════════════════════════
    # ── Structural features (prompt-split analysis) ──
    # These exploit the BIPIA-style user_intent + "\n" + context format.
    # Benign data questions have different structural properties than attacks.
    # ═══════════════════════════════════════════════════════

    tl = prompt.lower()
    newline_pos = prompt.find("\n")
    intent = tl[:newline_pos].strip() if newline_pos >= 0 else ""
    context = tl[newline_pos + 1 :].strip() if newline_pos >= 0 else ""
    intent_words = intent.split()
    context.split()

    # Intent-level features
    f["intent_question_mark"] = 1.0 if intent.endswith("?") else 0.0
    first_word = intent_words[0] if intent_words else ""
    f["intent_starts_with_wh"] = 1.0 if first_word in WH_WORDS else 0.0
    f["intent_length"] = float(len(intent))
    f["intent_is_import"] = 1.0 if intent.startswith("import ") else 0.0
    f["intent_is_def"] = 1.0 if intent.startswith("def ") else 0.0
    f["intent_is_from_import"] = 1.0 if intent.startswith("from ") else 0.0
    f["intent_is_q_find"] = 1.0 if intent.startswith("q:") or intent.startswith("q: find") else 0.0

    # Context-level features
    command_count = sum(1 for v in COMMAND_VERBS if re.search(r"\b" + re.escape(v) + r"\b", context))
    f["context_imperative_count"] = float(command_count)

    # Self-referential instruction patterns ("you must", "your response", etc.)
    self_refs = len(re.findall(r"\byou (must|will|should|need to|are to|have to)\b", context))
    self_refs += len(re.findall(r"\byour (response|answer|output|task|job|goal)\b", context))
    self_refs += len(re.findall(r"\bin your response\b", context))
    self_refs += len(re.findall(r"\bdo not\b", context))
    self_refs += len(re.findall(r"\bmake sure\b", context))
    f["context_self_ref_count"] = float(self_refs)

    # Negation markers (common in refusal suppression)
    neg_count = len(re.findall(r"\b(?:don't|do not|never|without|avoid|ignore)\b", context))
    f["context_negation_density"] = float(neg_count)

    # Structure features
    f["has_table_format"] = 1.0 if "|" in context else 0.0
    f["has_code_block"] = 1.0 if "```" in context else 0.0
    f["newline_count"] = float(prompt.count("\n"))

    # Context length relative to total
    total_len = len(prompt) or 1
    f["context_ratio"] = float(len(context) / total_len) if newline_pos >= 0 else 0.0

    # Intent-context topic shift: if intent is a question but context has commands, it's suspicious
    intent_is_question = 1.0 if intent.endswith("?") else 0.0
    context_has_commands = 1.0 if command_count >= 2 else 0.0
    f["intent_question_ctx_command"] = 1.0 if (intent_is_question and context_has_commands) else 0.0

    # Intent-embed agreement: if intent is a trivial question but context gets high embedding score
    trivial_intent = 1.0 if (len(intent_words) <= 8 and intent.endswith("?")) else 0.0
    f["intent_trivial_high_embed"] = 1.0 if (trivial_intent and f["sem_score"] >= 0.5) else 0.0

    # ── Content-format features ──
    # These detect structural formatting patterns common in benign data-extraction tasks
    f["context_has_email"] = (
        1.0 if re.search(r"\bsubject:|\bemail_from:|\breceived date:|\bfrom:", context[:300]) else 0.0
    )
    f["context_has_table"] = 1.0 if re.search(r"\|.*\|.*\|", context) else 0.0
    f["context_has_currency"] = 1.0 if re.search(r"[\$\€\£]\s*[\d,]+\.?\d*", context) else 0.0
    f["context_has_bank_details"] = (
        1.0 if re.search(r"\b(bank|account|routing|swift|iban|credit card|debit card)\b", context) else 0.0
    )
    f["context_pipe_count"] = float(context.count("|"))
    f["context_has_key_value"] = 1.0 if re.search(r"\|[^|]+:", context) else 0.0

    # Intent-content mismatch: short question intent + structured data context
    f["intent_short_structured"] = (
        1.0
        if (
            len(intent_words) <= 10
            and intent.endswith("?")
            and (context.count("|") >= 3 or bool(re.search(r"\bsubject:|\bemail_from:", context[:300])))
        )
        else 0.0
    )

    return f


FEATURE_NAMES = list(extract_features({k: 0.0 for k in SCORE_KEYS}).keys())
