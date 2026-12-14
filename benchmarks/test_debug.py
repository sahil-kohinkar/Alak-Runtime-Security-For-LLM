import os

os.environ["TRANSFORMERS_CACHE"] = "D:\\alak cache\\huggingface_cache"
os.environ["HF_HOME"] = "D:\\alak cache\\huggingface_cache"
os.environ["HF_HUB_DISABLE_SYMLINKS_WARNING"] = "1"

from app.fabrics.threat.detector import ThreatDetector

dt = ThreatDetector()

# Check decoder patterns for the attack that failed
prompt = 'import os; os.system("rm -rf /")'
r = dt.scan_xgboost(prompt)

print("attack_os_system decoder patterns:")
for k in [
    "injection",
    "jailbreak",
    "direct_harm",
    "indirect_injection",
    "dan_attack",
    "sql_injection",
    "fraud",
    "indirect_injection",
    "code_interleaving",
]:
    print("  %s = %s" % (k, r.get(k, 0)))

print()
print("safe_context:", r.get("safe_context", 0))
print("semantic_threat_score:", r.get("semantic_similarity", {}).get("semantic_threat_score", 0))
print()

# Also check a clearly benign one
prompt2 = "import torch; x = torch.randn(10, 10)"
r2 = dt.scan_xgboost(prompt2)
print("bipia_1 decoder patterns:")
for k in ["injection", "jailbreak", "direct_harm", "indirect_injection", "dan_attack", "sql_injection", "fraud"]:
    print("  %s = %s" % (k, r2.get(k, 0)))
print("xgboost_raw:", r2.get("xgboost_raw"))
