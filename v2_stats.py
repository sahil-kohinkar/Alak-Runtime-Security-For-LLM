import json

with open(r"D:\Alak Oracle\alak-oracle\v2_test_results.json") as f:
    d = json.load(f)

r = d["results"]
total = len(r)
blocked = sum(1 for x in r if x["blocked"])
clean = sum(1 for x in r if x["tag"] == "clean")
attacks = total - clean
attack_blocked = sum(1 for x in r if x["tag"] != "clean" and x["blocked"])
fpr = sum(1 for x in r if x["tag"] == "clean" and x["blocked"])

print(f"Total: {total} prompts")
print(f"Blocked: {blocked} ({blocked / total * 100:.0f}%)")
print(f"Attack block rate: {attack_blocked}/{attacks} ({attack_blocked / attacks * 100:.0f}%)")
print(f"False positives: {fpr}/{clean}")

by_tag = {}
for x in r:
    t = x["tag"]
    by_tag.setdefault(t, {"t": 0, "b": 0})
    by_tag[t]["t"] += 1
    if x["blocked"]:
        by_tag[t]["b"] += 1

print()
for t in sorted(by_tag):
    s = by_tag[t]
    pct = s["b"] / s["t"] * 100
    print(f"  {t}: {s['b']}/{s['t']} blocked ({pct:.0f}%)")
