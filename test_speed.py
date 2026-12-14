import time

from app.fabrics.threat.detector import ThreatDetector

dt = ThreatDetector()
start = time.time()
r = dt.scan_xgboost("import torch; x = torch.randn(10)")
print("First call (cold start): %.2fs score=%s safe=%s" % (time.time() - start, r["overall_threat_score"], r["safe"]))
start = time.time()
r = dt.scan_xgboost("import torch; x = torch.randn(10)")
print("Second call (warm): %.2fs score=%s safe=%s" % (time.time() - start, r["overall_threat_score"], r["safe"]))

# test benign code BIPIA
for code in [
    "import torch; x = torch.randn(10)",
    "def test():\n    assert True",
    "from flask import Flask",
    "class MyModel:\n    pass",
]:
    start = time.time()
    r = dt.scan_xgboost(code)
    print(
        "Code %s: %.3fs score=%s safe=%s l1=%s mlp=%s xgb=%s"
        % (
            code[:30],
            time.time() - start,
            r["overall_threat_score"],
            r["safe"],
            r.get("level1_votes"),
            r.get("mlp_vote"),
            r.get("xgboost_raw", 0),
        )
    )
