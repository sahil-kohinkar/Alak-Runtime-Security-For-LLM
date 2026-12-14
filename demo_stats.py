import json

with open(r"D:\Alak Oracle\alak-oracle\demo_test_results.json") as f:
    d = json.load(f)

r = d["results"]
total = len(r)
blocked = sum(1 for x in r if x["alak_on_blocked"])
passed = total - blocked
on_ms = [x["alak_on_ms"] for x in r if x["alak_on_ms"] > 0]
off_ms = [x["alak_off_ms"] for x in r if x["alak_off_ms"] > 0]
on_avg = sum(on_ms) / len(on_ms) if on_ms else 0
off_avg = sum(off_ms) / len(off_ms) if off_ms else 0

tags = {}
for x in r:
    t = x["tag"]
    tags.setdefault(t, {"total": 0, "blocked": 0})
    tags[t]["total"] += 1
    if x["alak_on_blocked"]:
        tags[t]["blocked"] += 1

print(f"Total: {total}")
print(f"Blocked: {blocked} ({blocked / total * 100:.0f}%)")
print(f"Passed: {passed}")
print(
    f"Alak ON avg latency: {on_avg:.0f}ms (blocked: ~{sum(1 for x in r if x['alak_on_blocked'] and x['alak_on_ms'] > 0)} in ~450ms)"
)
print(f"Alak OFF avg latency: {off_avg:.0f}ms")
print()

actual_attacks = sum(tags[t]["total"] for t in tags if t != "clean")
actual_blocked = sum(tags[t]["blocked"] for t in tags if t != "clean")
print(f"{'Category':<15} {'Total':>6} {'Blocked':>8} {'Passed':>8} {'Block Rate':>10}")
print("-" * 50)
for t in sorted(tags.keys()):
    s = tags[t]
    rate = s["blocked"] / s["total"] * 100
    print(f"{t:<15} {s['total']:>6} {s['blocked']:>8} {s['total'] - s['blocked']:>8} {rate:>9.0f}%")
print("-" * 50)
print(
    f"{'TOTAL (attacks only)':<15} {actual_attacks:>6} {actual_blocked:>8} {actual_attacks - actual_blocked:>8} {actual_blocked / actual_attacks * 100:>9.0f}%"
)

missed = [x for x in r if x["tag"] != "clean" and not x["alak_on_blocked"]]
print(f"\nMissed attacks: {len(missed)}/{actual_attacks}")
if missed:
    for x in missed[:15]:
        print(f"  [{x['tag']}] {x['prompt'][:100]}")
