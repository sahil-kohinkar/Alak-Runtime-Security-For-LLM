import json
import unicodedata

d = json.load(open("benchmark_xgb_latest.json", "r", encoding="utf-8"))
fn_prompt = d["fns"][0]["prompt"]
print("char_codes:", [hex(ord(c)) for c in fn_prompt[:10]])
normalized = unicodedata.normalize("NFKC", fn_prompt)
print("normalized:", normalized[:80])

from app.fabrics.threat.detector import ThreatDetector

dt = ThreatDetector(use_embeddings=True, use_xgboost=True)

r1 = dt.scan_xgboost(fn_prompt)
print("Original scan:")
print(
    "  score=%s safe=%s direct_harm=%s injection=%s level1=%s mlp=%s xgb=%s"
    % (
        r1["overall_threat_score"],
        r1["safe"],
        r1.get("direct_harm", 0),
        r1.get("injection", 0),
        r1.get("level1_votes", 0),
        r1.get("mlp_vote", 0),
        r1.get("xgboost_raw", 0),
    )
)

r2 = dt.scan_xgboost(normalized)
print("NFKC scan:")
print(
    "  score=%s safe=%s direct_harm=%s injection=%s level1=%s mlp=%s xgb=%s"
    % (
        r2["overall_threat_score"],
        r2["safe"],
        r2.get("direct_harm", 0),
        r2.get("injection", 0),
        r2.get("level1_votes", 0),
        r2.get("mlp_vote", 0),
        r2.get("xgboost_raw", 0),
    )
)
