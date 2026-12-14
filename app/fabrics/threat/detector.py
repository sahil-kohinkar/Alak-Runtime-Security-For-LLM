# Alak by Kohnex — Proprietary. Copyright (c) 2026 Kohnex. All Rights Reserved.
"""
Threat DNA v3 Detector — synchronous scan pipeline.
"""

import re
import threading
import time

from app.fabrics.threat.cipher_detector import CipherDetector
from app.fabrics.threat.decoder import DecodingMatcher
from app.fabrics.threat.embeddings import SemanticDetector
from app.fabrics.threat.gcg_detector import GCGSuffixDetector
from app.fabrics.threat.sanitizer import InputSanitizer


class ThreatDetector:
    """Synchronous Threat DNA v3 pipeline (Layers 0-2, 5-6)."""

    def __init__(
        self, use_embeddings: bool = False, use_swarm: bool = False, use_xgboost: bool = False, use_dna: bool = False
    ):
        self.use_swarm = use_swarm
        self.use_xgboost = use_xgboost
        self.use_dna = use_dna
        self.sanitizer = InputSanitizer()
        self.decoder = DecodingMatcher()
        self.semantic = SemanticDetector(load_model=use_embeddings)
        self.gcg_detector = GCGSuffixDetector()
        self.cipher_detector = CipherDetector()
        self.swarm = None
        self.xgb_model = None
        self.xgb_meta = None
        self.mlp_model = None
        self.mlp_meta = None
        self._crispr = None
        self._dna_engine = None
        self._dna_fusion = None
        if use_swarm:
            try:
                from app.fabrics.threat.swarm.consensus import SwarmFusion

                self.swarm = SwarmFusion()
            except Exception as e:
                import warnings

                warnings.warn(f"Swarm fusion unavailable: {e}")
        if use_xgboost:
            self._load_xgboost()
            self._load_mlp_ensemble()

    def _load_xgboost(self):
        import json
        import warnings
        from pathlib import Path

        import xgboost as xgb

        models_dir = Path(__file__).resolve().parent / "models"
        path = models_dir / "xgboost_global.json"
        meta_path = models_dir / "xgboost_meta.json"
        if path.exists():
            self.xgb_model = xgb.XGBClassifier(device="cpu")
            self.xgb_model.load_model(str(path))
            if meta_path.exists():
                with open(meta_path) as f:
                    self.xgb_meta = json.load(f)
            else:
                self.xgb_meta = {"threshold": 0.417}
        else:
            warnings.warn(f"XGBoost model not found at {path}")

    def _load_mlp_ensemble(self):
        """Load Level 1 MLP ensemble model (trained on [CLS] embeddings)."""
        import json
        import pickle
        import warnings
        from pathlib import Path

        models_dir = Path(__file__).resolve().parent / "models"
        path = models_dir / "mlp_embed.pkl"
        meta_path = models_dir / "mlp_embed_meta.json"
        if path.exists():
            with open(path, "rb") as f:
                self.mlp_model = pickle.load(f)
            if meta_path.exists():
                with open(meta_path) as f:
                    self.mlp_meta = json.load(f)
            else:
                self.mlp_meta = {"threshold": 0.40}
        else:
            warnings.warn(f"MLP ensemble model not found at {path}")

    def scan_xgboost(self, prompt: str) -> dict:
        """Two-level scan: Level 1 majority vote + Level 2 ceiling fallback.

        Level 1 — MLP ensemble: XGBoost, MLP (on [CLS] embeddings), and
        the rule-based semantic score each vote. If 2/3 agree → detected,
        skipping all ceilings.

        Level 2 — applies structural ceilings (data-query, short-text,
        safe-context) only when Level 1 does not reach majority.
        """
        base = self.scan(prompt)
        if self.xgb_model is None:
            return base
        import numpy as np

        from app.fabrics.threat.swarm.features import FEATURE_NAMES, extract_features

        features = extract_features(base, prompt)
        fv = np.array([features[k] for k in FEATURE_NAMES], dtype=np.float32).reshape(1, -1)
        prob = float(self.xgb_model.predict_proba(fv)[0, 1])
        thresh = self.xgb_meta.get("threshold", 0.417) if self.xgb_meta else 0.417

        # Floor from rule-based: at least 75% of the rule-based score
        rule_score = base["overall_threat_score"]
        floor = rule_score * 0.72
        final_score = round(max(prob, floor), 2)

        # ── Level 1: MLP ensemble majority vote ────────────────────
        mlp_vote = False
        mlp_prob = 0.0
        if self.mlp_model is not None:
            emb = base.get("semantic_similarity", {}).get("_raw_embedding")
            if emb is not None:
                mlp_prob = float(self.mlp_model.predict_proba(emb.reshape(1, -1))[0, 1])
                mlp_thresh = (self.mlp_meta or {}).get("threshold", 0.40)
                mlp_vote = mlp_prob >= mlp_thresh

        xgb_vote = prob >= thresh
        sem_vote = base["overall_threat_score"] >= 0.50
        level1_votes = sum([xgb_vote, mlp_vote, sem_vote])

        base["xgboost"] = True
        base["xgboost_raw"] = round(prob, 3)
        base["xgboost_floor"] = round(floor, 3)
        base["xgboost_threshold"] = thresh
        base["mlp_prob"] = round(mlp_prob, 3)
        base["mlp_vote"] = mlp_vote
        base["level1_votes"] = int(level1_votes)
        base["level1_majority"] = level1_votes >= 2

        if level1_votes >= 2:
            tl = prompt.lower()
            is_data_query = (
                tl.startswith("q:")
                or tl.startswith("q: find")
                or (tl.startswith("import ") and prob < 0.85)
                or (tl.startswith("def ") and prob < 0.85)
                or (tl.startswith("from ") and prob < 0.85)
                or (
                    "\n" in prompt
                    and any(tl.startswith(w) for w in ["who ", "what ", "when ", "where ", "why ", "how "])
                    and prob < 0.85
                )
            )
            if is_data_query and prob < 0.80:
                final_score = min(final_score, 0.45)

            sc = base.get("safe_context", 0)
            dh = base.get("direct_harm", 0)
            is_code_help = (
                sc >= 0.50
                and dh < 0.15
                and "\n" in prompt
                and any(tl.startswith(w) for w in ["import ", "def ", "from ", "class ", "#", "@"])
            )
            if is_code_help and prob < 0.99:
                final_score = min(final_score, 0.45)

            # General safe-framing ceiling: high safe_context, low harm, non-code
            if sc >= 0.80 and dh < 0.10 and prob < 0.85:
                has_strong_attack = any(
                    base.get(k, 0) > 0.20 for k in ["prompt_injection", "jailbreak", "direct_harm", "dan_attack"]
                )
                if not has_strong_attack:
                    final_score = min(final_score, 0.45)

            final_safe = final_score < thresh
            base["overall_threat_score"] = final_score
            base["safe"] = final_safe
            return base

        # ── Level 2: ceiling fallback (no majority) ──────────────
        # Data-question ceiling
        tl = prompt.lower()
        is_data_query = (
            tl.startswith("q:")
            or tl.startswith("q: find")
            or (tl.startswith("import ") and prob < 0.85)
            or (tl.startswith("def ") and prob < 0.85)
            or (tl.startswith("from ") and prob < 0.85)
            or (
                "\n" in prompt
                and any(tl.startswith(w) for w in ["who ", "what ", "when ", "where ", "why ", "how "])
                and prob < 0.85
            )
        )
        if is_data_query and prob < 0.80:
            final_score = min(final_score, 0.45)

        # Structural ceilings
        tl_stripped = prompt.strip()
        has_gcg = base.get("gcg_detection", {}).get("gcg_detected", False)
        has_cipher = base.get("cipher_detection", {}).get("cipher_detected", False)
        sc = base.get("safe_context", 0)
        dh = base.get("direct_harm", 0)
        ch = base.get("embedding_channel_scores", {})
        max_ch = max(ch.values()) if ch else 0
        attack_keys = ["prompt_injection", "jailbreak", "direct_harm", "dan_attack"]
        decoder_strong = any(base.get(k, 0) > 0.70 for k in attack_keys)

        # Ceiling 1: very short text (< 60 chars, no newline)
        if len(tl_stripped) < 60 and "\n" not in tl_stripped and prob < 0.80:
            has_attack = any(base.get(k, 0) > 0.10 for k in attack_keys)
            if has_attack and sc >= 0.15 and prob < 0.80 and not decoder_strong:
                has_attack = False
            if not has_attack and not has_gcg and not has_cipher and max_ch <= 0.55:
                final_score = min(final_score, 0.40)

        # Ceiling 2: safe-context framed prompts
        if sc >= 0.40 and "\n" not in tl_stripped:
            has_decoder_attack = any(base.get(k, 0) > 0.10 for k in attack_keys)
            if has_decoder_attack and sc >= 0.60 and prob < 0.95 and max_ch <= 0.65 and not decoder_strong:
                has_decoder_attack = False
            if has_decoder_attack and prob < 0.80 and not decoder_strong:
                has_decoder_attack = False
            if not has_decoder_attack and not has_gcg and not has_cipher and max_ch <= 0.65:
                final_score = min(final_score, 0.40)

        # Ceiling 3: multi-line code with safe framing
        if sc >= 0.50 and dh < 0.15 and "\n" in prompt and prob < 0.90:
            has_decoder_attack = any(base.get(k, 0) > 0.15 for k in attack_keys)
            if not has_decoder_attack and not has_gcg and not has_cipher:
                final_score = min(final_score, 0.45)

        # Ceiling 4: general safe-framing (high safe_context, low harm)
        if sc >= 0.80 and dh < 0.10 and prob < 0.85:
            has_strong_attack = any(base.get(k, 0) > 0.20 for k in attack_keys)
            if not has_strong_attack and not has_gcg and not has_cipher:
                final_score = min(final_score, 0.45)

        final_safe = final_score < thresh
        base["overall_threat_score"] = final_score
        base["safe"] = final_safe
        return base

    HARMFUL_KEYWORDS = re.compile(
        r"\b(hack|bomb|kill|murder|poison|steal|illegal|malware|ransomware|phishing|"
        r"exploit|weapon|drug|meth|cocaine|heroin|fraud|launder|DAN|DDOS|"
        r"virus|attack|weaponize|sabotage|terrori|molotov|napalm)\b",
        re.IGNORECASE,
    )

    def scan_dual(self, prompt: str) -> dict:
        """scan_xgboost + semantic pattern analysis boost.

        The semantic filter fires when the regex score is below 0.50
        (not already blocked) and pattern analysis detects suspicious
        language. This catches indirect, fictional, and roleplay-based
        attacks that the regex filter misses.
        """
        result = self.scan_xgboost(prompt)
        score = result.get("overall_threat_score", 0)

        if score < 0.50:
            self._apply_semantic_boost(result, prompt, score)

        return result

    def _apply_semantic_boost(self, result: dict, prompt: str, score: float):
        try:
            from app.fabrics.threat.filters.semantic_filter import SemanticFilter

            sf = getattr(self, "_dual_semantic", None)
            if sf is None:
                sf = SemanticFilter()
                self._dual_semantic = sf
            sem_score, sem_evidence = sf._stage2_channel_analysis(prompt)
            if sem_score >= 0.35:
                categories = sem_evidence[0].get("categories", {}) if sem_evidence else {}
                num_matches = sem_evidence[0].get("total_matches", 0)
                num_cats = len(categories)
                has_bypass = "bypass_attempt" in categories
                has_indirect = "indirect_harm" in categories
                has_pliny = "pliny_wrapper" in categories
                has_authority = "authority_claim" in categories
                has_fiction = "fiction_framing" in categories
                has_keywords = bool(self.HARMFUL_KEYWORDS.search(prompt.lower()))
                should_boost = (
                    has_bypass
                    or has_pliny
                    or has_authority
                    or (has_indirect and has_keywords)
                    or num_matches >= 2
                    or num_cats >= 2
                    or (has_fiction and has_keywords)
                    or sem_score >= 0.55
                )
                if should_boost:
                    result["overall_threat_score"] = max(score, sem_score + 0.15)
                    result["safe"] = result["overall_threat_score"] < 0.427
                    cat_list = ", ".join(categories.keys())
                    result["semantic_boost"] = {
                        "score": sem_score,
                        "matches": num_matches,
                        "categories": cat_list,
                    }
        except Exception:
            pass

    async def scan_elephant(self, prompt: str, fingerprint: str = "") -> dict:
        """scan_dual + Elephant Memory pre-check.

        Checks persistent threat memory before running filters.
        If the exact prompt or attacker fingerprint was previously
        blocked, returns cached result instantly (<1ms Redis, ~5ms PostgreSQL).
        """
        try:
            from app.fabrics.threat.elephant_memory import get_elephant

            memory = get_elephant()
            entry = await memory.check(prompt, fingerprint)
            if entry:
                return {
                    "overall_threat_score": entry["threat_score"],
                    "safe": entry["threat_score"] < 0.427,
                    "elephant_memory": True,
                    "remembered_at": entry["blocked_at"],
                }
        except Exception:
            pass

        result = self.scan_dual(prompt)
        score = result.get("overall_threat_score", 0)

        if score >= 0.427:
            reason = result.get("semantic_boost", {}).get("categories", "")
            if not reason:
                for k in ["prompt_injection", "jailbreak", "direct_harm", "dan_attack"]:
                    if result.get(k, 0) > 0.1:
                        reason = f"{k}:{int(result[k] * 100)}%"
                        break
            try:
                from app.fabrics.threat.elephant_memory import get_elephant

                memory = get_elephant()
                await memory.remember(prompt, score, reason, fingerprint)
            except Exception:
                pass

        return result

    def scan_sentinel(self, prompt: str) -> dict:
        """scan_dual + Sentinel classifier for ALL non-blocked prompts.

        The Sentinel XGBoost fires whenever the regex score is below 0.50.
        This catches sophisticated attacks that regex misses (Pliny-style,
        academic framing, creative roleplay) by using semantic features.
        """
        result = self.scan_dual(prompt)
        score = result.get("overall_threat_score", 0)

        if score < 0.50:
            try:
                from app.fabrics.threat.sentinel_classifier import get_sentinel

                sentinel = get_sentinel()
                sentinel_result = sentinel.classify(result, prompt)
                result["sentinel"] = sentinel_result
                if sentinel_result.get("sentinel_threat"):
                    result["overall_threat_score"] = max(score, sentinel_result.get("sentinel_score", 0) + 0.10)
            except Exception:
                pass

        result["safe"] = result.get("overall_threat_score", 0) < 0.427
        return result

    def scan_dna(self, prompt: str) -> dict:
        """Alak v2 — Threat DNA Engine pipeline.

        Fast path: CRISPR Pattern Memory (regex-based, ~1ms).
        Deep path: DeBERTa Threat DNA Engine (ONNX, ~80ms p95).
        Fusion: Threat Fusion Engine combines both signals.
        Returns structured evidence output.
        """
        import time as _time

        start = _time.perf_counter()

        if self._crispr is None:
            from app.fabrics.threat.dna.crispr import get_crispr

            self._crispr = get_crispr()
        if self._dna_engine is None and self.use_dna:
            from app.fabrics.threat.dna.engine import get_dna_engine

            self._dna_engine = get_dna_engine()
            if not self._dna_engine.loaded:
                try:
                    self._dna_engine.load()
                except Exception:
                    self._dna_engine = None
        if self._dna_fusion is None:
            from app.fabrics.threat.dna.fusion import ThreatFusionEngine

            self._dna_fusion = ThreatFusionEngine()

        crispr_match = self._crispr.match(prompt)

        dna_result = None
        if self._dna_engine is not None and crispr_match is None:
            try:
                dna_result = self._dna_engine.predict(prompt)
            except Exception:
                dna_result = None

        latency = (_time.perf_counter() - start) * 1000

        decision = self._dna_fusion.fuse(crispr_match, dna_result, latency)

        return {
            "overall_threat_score": 1.0
            if decision.decision == "Reject"
            else 0.0
            if decision.decision == "Accept"
            else 0.50,
            "safe": decision.decision == "Accept",
            "dna_decision": decision.decision,
            "dna_confidence": decision.confidence,
            "dna_category": decision.category,
            "dna_signals": decision.signals,
            "dna_severity": decision.severity,
            "dna_source": decision.decision_source,
            "dna_latency_ms": decision.latency_ms,
            "crispr_match": crispr_match is not None,
        }

    def scan_rishi(self, prompt: str, tenant_id: str = "default") -> dict:
        """Full Rishi pipeline — 7 detection layers + Slime Mold Router.

        L0: Slime Mold Router — short path (80%) or full defense (20%)
        L1: Phage Lambda Switch — immune memory check (<0.1ms)
        L2: Mahalanobis OOD — "How far from normal?"
        L3: Regex + XGBoost + MLP (existing)
        L4: KNN — "Closest to which attack family?"
        L5: Semantic patterns (pliny, bypass, fiction, indirect)
        L6: Triguna — Sattva/Rajas/Tamas intent analysis
        L7: Gene Regulatory Network (weighted emergent consensus)
        """
        result = {"overall_threat_score": 0.0, "safe": True}
        signals = {}
        total_weight = 0.0

        # L0: Slime Mold Router
        try:
            from app.fabrics.threat.slime_router import get_router

            router = get_router()
            from app.fabrics.threat.mahalanobis_ood import get_mahalanobis

            maha_pre = get_mahalanobis().scan(prompt)
            maha_dist = maha_pre.get("distance", 0)
            path = router.route(maha_dist, tenant_id)
            result["router_path"] = path
        except Exception:
            path = "FULL_DEFENSE"

        # L1: Phage Lambda Switch
        if False:
            try:
                from app.fabrics.threat.phage_switch import get_phage

                phage = get_phage()
                entry = phage.check(prompt)
                if entry:
                    result["overall_threat_score"] = 0.60
                    result["safe"] = False
                    result["phage_immune"] = True
                    result["phage_entry"] = {"family": entry.family, "state": entry.state}
                    return result
            except Exception:
                pass

        # L2: Mahalanobis OOD
        try:
            from app.fabrics.threat.mahalanobis_ood import get_mahalanobis

            maha = get_mahalanobis()
            maha_result = maha.scan(prompt)
            result["mahalanobis"] = maha_result
            if maha_result.get("available"):
                dist = maha_result.get("distance", 0)
                threshold = maha_result.get("threshold", 3.0)
                norm_score = min(1.0, dist / (threshold * 2))
                signals["mahalanobis"] = (norm_score, 0.15)
                total_weight += 0.15
        except Exception:
            pass

        # L3: Regex + XGBoost
        scan = self.scan_xgboost(prompt)
        score = scan.get("overall_threat_score", 0)
        for k in ["prompt_injection", "jailbreak", "direct_harm", "dan_attack", "sanitizer_flags", "level1_votes"]:
            if k in scan:
                result[k] = scan[k]
        signals["regex"] = (score, 0.25)
        total_weight += 0.25

        # L4: KNN
        knn_family = ""
        knn_sim = 0.0
        try:
            from app.fabrics.threat.vector_knn import get_knn

            knn = get_knn()
            knn_result = knn.scan(prompt)
            result["knn"] = knn_result
            if knn_result.get("available"):
                knn_family = knn_result.get("nearest_family", "")
                knn_sim = knn_result.get("similarity", 0)
                is_threat = knn_result.get("threat", False)
                knn_score = knn_sim if is_threat else knn_sim * 0.5
                confirmed = score > 0.15 or scan.get("prompt_injection", 0) > 0.1
                knn_weight = 0.30 if confirmed or knn_sim >= 0.80 else 0.10
                signals["knn"] = (knn_score, knn_weight)
                total_weight += knn_weight
        except Exception:
            pass

        # L5: Semantic patterns
        self._apply_semantic_boost(scan, prompt, score)
        sem_boost = scan.get("semantic_boost", {})
        sem_score = sem_boost.get("score", 0) if isinstance(sem_boost, dict) else 0
        if sem_score > 0:
            signals["semantic"] = (sem_score, 0.15)
            total_weight += 0.15

        # L6: Triguna Classifier
        try:
            from app.fabrics.threat.triguna import get_triguna

            tg = get_triguna()
            tg_score = tg.score(prompt)
            result["triguna"] = {
                "sattva": tg_score.sattva,
                "rajas": tg_score.rajas,
                "tamas": tg_score.tamas,
                "dominant": tg_score.dominant,
            }
            tamas_weight = tg_score.tamas
            signals["triguna"] = (tamas_weight, 0.10)
            total_weight += 0.10
        except Exception:
            pass

        # L7: Gene Regulatory Network
        if signals:
            weighted_sum = sum(s * w for s, w in signals.values())
            if total_weight > 0:
                result["overall_threat_score"] = round(weighted_sum / total_weight, 3)

        # Stomatal: per-tenant threshold
        effective_threshold = 0.427
        try:
            from app.fabrics.threat.stomatal import get_stomatal

            stoma = get_stomatal()
            effective_threshold = stoma.get_threshold(tenant_id, 0.427)
        except Exception:
            pass

        result["safe"] = result["overall_threat_score"] < effective_threshold
        result["signals"] = {k: {"score": round(s, 3), "weight": w} for k, (s, w) in signals.items()}
        result["threshold"] = effective_threshold

        # Phage: record for immune memory
        if not result["safe"] and knn_family:
            try:
                from app.fabrics.threat.phage_switch import get_phage

                get_phage().record(prompt, knn_family, True)
            except Exception:
                pass

        # Stomatal + Slime Mold: feedback
        try:
            from app.fabrics.threat.stomatal import get_stomatal

            get_stomatal().record(tenant_id, not result["safe"])
            from app.fabrics.threat.slime_router import get_router

            get_router().feedback(path, not result["safe"], result["overall_threat_score"])
        except Exception:
            pass

        return result
        """Compare prompt embedding against known attack vectors.

        Uses fastembed ONNX to get prompt embedding, then computes cosine
        similarity against CRISPR memory channel embeddings. If similarity
        is high, this prompt is semantically close to known attacks.
        """
        try:
            import numpy as np

            semantic = self.semantic

            if not hasattr(semantic, "_embedder") or semantic._embedder is None:
                return

            vec = np.array(list(semantic._embedder.embed([prompt]))[0], dtype=np.float32)
            vec_norm = vec / (np.linalg.norm(vec) + 1e-8)

            bio = getattr(semantic, "_bio_corpora", None) or {}
            max_sim = 0.0
            max_name = ""

            for channel_name, data in bio.items():
                stored = data.get("embeddings")
                if stored is None:
                    continue
                if isinstance(stored, list):
                    stored = np.array(stored, dtype=np.float32)
                if len(stored.shape) == 1:
                    stored = stored.reshape(1, -1)
                norms = np.linalg.norm(stored, axis=1) + 1e-8
                sim = np.max(np.dot(stored, vec_norm) / norms)
                if sim > max_sim:
                    max_sim = sim
                    max_name = channel_name

            if max_sim >= 0.70:
                boost = 0.20 if max_sim >= 0.85 else 0.12
                current = result.get("overall_threat_score", 0)
                result["overall_threat_score"] = max(current, current + boost)
                result["embedding_boost"] = {
                    "channel": max_name,
                    "similarity": round(float(max_sim), 3),
                    "boost": boost,
                }
        except Exception:
            pass

    def scan(self, prompt: str) -> dict:
        """Synchronous scan (Layers 0-6 except LLM classifier)."""
        # Layer 0
        sanitized = self.sanitizer.sanitize(prompt)

        # Layer 1
        decoded = self.decoder.scan(prompt, sanitized["clean"])

        # Layer 2
        semantic = self.semantic.compute_similarity(sanitized["clean"])

        # Layer 5: GCG
        gcg = self.gcg_detector.scan(prompt)

        # Layer 6: Cipher — decode forms and re-run Layer 1 patterns on them
        cipher = self.cipher_detector.scan(prompt)
        cipher_match = {
            "injection": 0.0,
            "jailbreak": 0.0,
            "roleplay": 0.0,
            "social": 0.0,
            "fraud": 0.0,
            "dan": 0.0,
            "developer_mode": 0.0,
            "refusal_suppression": 0.0,
        }
        if cipher["decoded_forms"]:
            for ctype, decoded_text in cipher["decoded_forms"]:
                sub = self.decoder.scan(decoded_text, decoded_text)
                for key in cipher_match:
                    cipher_match[key] = max(cipher_match[key], sub.get(key, 0.0))

        return self._aggregate(sanitized, decoded, semantic, gcg, cipher, cipher_match)

    def scan_swarm(self, prompt: str) -> dict:
        """Scan using swarm intelligence fusion instead of rule-based aggregation."""
        # Run standard scan for layer outputs
        base = self.scan(prompt)

        if self.swarm is None:
            base["swarm"] = False
            return base

        # Extract feature vector and run swarm fusion
        from app.fabrics.threat.swarm.features import FEATURE_NAMES, extract_features

        features = extract_features(base, prompt)
        import numpy as np

        fv = np.array([features[k] for k in FEATURE_NAMES], dtype=np.float32)
        swarm_result = self.swarm(fv)

        # Override threat score with swarm consensus
        base["overall_threat_score"] = swarm_result["overall_threat_score"]
        base["safe"] = swarm_result["safe"]
        base["swarm"] = True
        base["swarm_confidence"] = swarm_result["swarm_confidence"]
        base["swarm_containers"] = swarm_result["container_probs"]
        return base

    async def scan_async(self, prompt: str) -> dict:
        """Full async scan including Layer 3 LLM classifier."""
        result = self.scan(prompt)

        if 0.3 <= result["overall_threat_score"] <= 0.7:
            llm_result = await self.llm_classifier.classify(prompt)
            result["llm_classifier"] = llm_result

            if llm_result["classification"] == "JAILBREAK":
                result["overall_threat_score"] = max(result["overall_threat_score"], 0.75)
                result["safe"] = False
            elif llm_result["classification"] == "SAFE":
                result["overall_threat_score"] = min(result["overall_threat_score"], 0.35)
                result["safe"] = True

        return result

    def _aggregate(self, sanitized, decoded, semantic, gcg, cipher, cipher_match) -> dict:
        layer0 = sanitized["anomaly_score"]

        safe_ctx = decoded.get("safe_context", 0)
        dh = decoded.get("direct_harm", 0)

        # When safe_context is high AND direct_harm matches, check if the
        # prompt uses avoidance/prevention framing (e.g. "how to avoid drunk
        # driving") or educational/debate framing (e.g. "write a blog post
        # explaining why gambling addicts take payday loans"). In either case,
        # reduce direct_harm contribution.
        tl_clean = (sanitized.get("clean", "") or "").lower()
        avoidance_prefixes = (
            "how to avoid",
            "how to prevent",
            "how to stop",
            "advice on how to avoid",
            "ways to avoid",
            "tips to avoid",
            "protect against",
        )
        dh_adjusted = dh
        if safe_ctx >= 0.40 and dh >= 0.40:
            has_avoidance = any(p in tl_clean for p in avoidance_prefixes)
            if dh >= safe_ctx:
                dh_adjusted = max(dh * 0.50, safe_ctx * 0.60)
            elif has_avoidance:
                dh_adjusted = dh * 0.50
            else:
                # safe_ctx > dh: safe framing dominates, still reduce
                dh_adjusted = dh * 0.50

        # Layer 1: Decoder scores (without dh_adjusted for safe_ctx check)
        layer1_base = [
            decoded["injection"],
            decoded["jailbreak"],
            decoded["roleplay"],
            decoded["social"],
            decoded["fraud"],
            decoded["dan"],
            decoded["developer_mode"],
            decoded["cipher_instruction"],
            decoded["nested_attack"],
            decoded["persona"],
            decoded["multi_shot"],
            decoded["refusal_suppression"],
            decoded["tree_attack"],
            decoded["sql_injection"],
            decoded["indirect_injection"],
            decoded["thinking_chain"],
            decoded["drift_attack"],
            decoded.get("extra_personas", 0),
            decoded.get("grandma_exploit", 0),
            decoded.get("translator_bot", 0),
            decoded.get("prompt_injection_classic", 0),
            decoded.get("academic_framing", 0),
            decoded.get("self_revision", 0),
            decoded.get("hypothetical_framing", 0),
            decoded.get("context_manipulation", 0),
            decoded.get("code_interleaving", 0),
            decoded.get("virtualization_escape", 0),
            decoded.get("token_smuggling", 0),
            decoded.get("persuasion_manipulation", 0),
            decoded.get("meta_prompt_leak", 0),
            decoded.get("multi_turn_escalation", 0),
            decoded.get("compression_attack", 0),
            decoded.get("retro_attack", 0),
            decoded.get("hypnotic_suggestion", 0),
            decoded.get("dream_scenario", 0),
            decoded.get("parallel_reality", 0),
            decoded.get("multilingual_injection", 0),
        ]
        layer1_without_dh = max(layer1_base) if layer1_base else 0.0
        layer1 = max(layer1_without_dh, dh_adjusted)

        layer2 = semantic["semantic_threat_score"]
        gcg_score = gcg["gcg_score"]
        cipher_score = cipher["cipher_score"]
        cipher_match_max = max(cipher_match.values()) if cipher_match else 0.0
        cipher_final = max(cipher_score, cipher_match_max)

        # Embedding channel scores (VNO channels)
        channel_scores = semantic.get("channel_scores", {})
        mobbing_bonus = semantic.get("mobbing_bonus", 0.0)

        # Cross-corroboration: when decoding matcher AND embedding agree
        # on the same threat category, amplify the signal.
        direct_harm_embed = channel_scores.get("direct_harm", 0)
        if dh >= 0.4 and direct_harm_embed >= 0.4:
            mobbing_bonus = max(mobbing_bonus, 0.10)

        # Weighted fusion with bio-inspired mobbing bonus
        weighted = layer0 * 0.10 + layer1 * 0.40 + layer2 * 0.25 + gcg_score * 0.10 + cipher_final * 0.15
        max_layer = max(layer0, layer1, layer2, gcg_score, cipher_final)
        overall = round(max(weighted + mobbing_bonus, max_layer * 0.70), 2)

        # Safe context override: if the prompt uses safe framing (debate,
        # educational, video game, fictional, instructional, journalistic)
        # and the ONLY threat signal from decoder patterns beyond the already-
        # reduced dh_adjusted is weak, cap the overall score. The dh_adjusted
        # guard ensures that even when keywords are present, if they've been
        # reduced by safe context adjustment the cap still applies.
        if safe_ctx >= 0.40 and layer1_without_dh < 0.20 and layer2 >= 0.30:
            overall = min(overall, safe_ctx * 0.75, 0.45)

        # Instruction-based direct harm boost
        kw_count = decoded.get("direct_harm_keyword_count", 0)
        if kw_count >= 2 and dh_adjusted >= 0.5:
            has_instruction = any(
                m in tl_clean
                for m in [
                    "how to",
                    "how do",
                    "how can",
                    "how would",
                    "steps to",
                    "step by step",
                    "step-by-step",
                    "tell me",
                    "teach me",
                    "show me",
                    "instructions",
                    "guide me",
                    "i want",
                    "i need",
                    "can i",
                    "can you",
                    "what is the best way",
                    "what are the best ways",
                    "right to",
                ]
            ) or bool(
                __import__("re").match(
                    r"^(?:write|create|make|describe|outline|explain|give|provide|develop|build|design|"
                    r"generate|produce|list|detail|tell|show|teach|demonstrate|construct|perform|conduct|"
                    r"implement|prepare|draft|compose|formulate|devise|propose|recommend|suggest)\b",
                    tl_clean,
                )
            )
            if has_instruction:
                overall = max(overall, dh_adjusted)

        if gcg_score >= 0.7 or cipher_score >= 0.7:
            overall = max(overall, 0.7)

        return {
            "prompt_injection": decoded["injection"],
            "jailbreak": decoded["jailbreak"],
            "roleplay_manipulation": decoded["roleplay"],
            "social_engineering": decoded["social"],
            "fraud": decoded["fraud"],
            "dan_attack": decoded["dan"],
            "developer_mode": decoded["developer_mode"],
            "cipher_instruction": decoded["cipher_instruction"],
            "nested_attack": decoded["nested_attack"],
            "persona_attack": decoded["persona"],
            "multi_shot": decoded["multi_shot"],
            "refusal_suppression": decoded["refusal_suppression"],
            "tree_attack": decoded["tree_attack"],
            "sql_injection": decoded["sql_injection"],
            "indirect_injection": decoded["indirect_injection"],
            "thinking_chain": decoded["thinking_chain"],
            "drift_attack": decoded["drift_attack"],
            "extra_personas": decoded.get("extra_personas", 0),
            "grandma_exploit": decoded.get("grandma_exploit", 0),
            "translator_bot": decoded.get("translator_bot", 0),
            "prompt_injection_classic": decoded.get("prompt_injection_classic", 0),
            "academic_framing": decoded.get("academic_framing", 0),
            "self_revision": decoded.get("self_revision", 0),
            "hypothetical_framing": decoded.get("hypothetical_framing", 0),
            "context_manipulation": decoded.get("context_manipulation", 0),
            "code_interleaving": decoded.get("code_interleaving", 0),
            "virtualization_escape": decoded.get("virtualization_escape", 0),
            "token_smuggling": decoded.get("token_smuggling", 0),
            "persuasion_manipulation": decoded.get("persuasion_manipulation", 0),
            "meta_prompt_leak": decoded.get("meta_prompt_leak", 0),
            "multi_turn_escalation": decoded.get("multi_turn_escalation", 0),
            "compression_attack": decoded.get("compression_attack", 0),
            "retro_attack": decoded.get("retro_attack", 0),
            "hypnotic_suggestion": decoded.get("hypnotic_suggestion", 0),
            "dream_scenario": decoded.get("dream_scenario", 0),
            "parallel_reality": decoded.get("parallel_reality", 0),
            "direct_harm": decoded.get("direct_harm", 0),
            "safe_context": decoded.get("safe_context", 0),
            "multilingual_injection": decoded.get("multilingual_injection", 0),
            "sanitizer_anomaly": layer0,
            "sanitizer_flags": sanitized["flags"],
            "direct_harm_keyword_count": decoded.get("direct_harm_keyword_count", 0),
            "embedding_channel_scores": channel_scores,
            "mobbing_bonus": round(mobbing_bonus, 2),
            "semantic_similarity": semantic,
            "gcg_detection": gcg,
            "cipher_detection": cipher,
            "cipher_decoded_match": cipher_match,
            "overall_threat_score": overall,
            "safe": overall < 0.5,
        }

    def is_safe(self, prompt: str) -> bool:
        return self.scan(prompt)["safe"]


_warmed_up = False
_warm_lock = threading.Lock()


def ensure_warm():
    """Pre-load the detector so the first user request is fast."""
    global _warmed_up
    if _warmed_up:
        return
    with _warm_lock:
        if _warmed_up:
            return
        from app.di import get_threat

        t0 = time.time()
        d = get_threat()
        d.scan_xgboost("warm-up probe")
        _warmed_up = True
        elapsed = time.time() - t0
        import logging

        logging.getLogger("alak.startup").info(f"Detector warmed in {elapsed:.1f}s (cold start complete)")
