"""
Run the labeled evaluation set through the triage pipeline and measure:
- Whether at least one expected technique was correctly identified
- Hallucination rate (cited technique IDs that don't exist)
- Severity calibration (rough check against expected minimum severity)
"""
import json
import time
from triage_lib import triage_alert

SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}

with open("data/raw/eval_alerts.json", encoding="utf-8") as f:
    eval_set = json.load(f)

results = []
start = time.time()

def parent(tid):
    return tid.split(".")[0]

for case in eval_set:
    print(f"Running case {case['id']}...")
    output = triage_alert(case["alert"])

    predicted = set(output.get("likely_techniques", []))
    expected = set(case["expected_techniques"])
    predicted_parents = {parent(t) for t in predicted}
    expected_parents = {parent(t) for t in expected}

    if expected:
        hit = len(predicted & expected) > 0 or len(predicted_parents & expected_parents) > 0
    else:
        hit = len(predicted) == 0

    hallucinated = len(output.get("_hallucinated_ids", [])) > 0

    pred_sev = output.get("severity", "unknown")
    expected_min = case["expected_severity_min"]
    severity_ok = (SEVERITY_RANK.get(pred_sev, -1) >= SEVERITY_RANK.get(expected_min, 0))

    results.append({
        "id": case["id"],
        "expected": sorted(expected),
        "predicted": sorted(predicted),
        "technique_hit": hit,
        "hallucinated": hallucinated,
        "predicted_severity": pred_sev,
        "expected_min_severity": expected_min,
        "severity_ok": severity_ok,
    })

elapsed = time.time() - start
print(f"\nCompleted {len(eval_set)} cases in {elapsed:.0f}s\n")

n = len(results)
technique_accuracy = sum(r["technique_hit"] for r in results) / n
hallucination_rate = sum(r["hallucinated"] for r in results) / n
severity_accuracy = sum(r["severity_ok"] for r in results) / n

print("=== Evaluation Summary ===")
print(f"Technique identification accuracy: {technique_accuracy:.1%} ({sum(r['technique_hit'] for r in results)}/{n})")
print(f"Hallucination rate: {hallucination_rate:.1%} ({sum(r['hallucinated'] for r in results)}/{n})")
print(f"Severity calibration (>= expected minimum): {severity_accuracy:.1%} ({sum(r['severity_ok'] for r in results)}/{n})")

print("\n=== Per-case detail ===")
for r in results:
    status = "OK" if r["technique_hit"] else "MISS"
    hall = " [HALLUCINATED]" if r["hallucinated"] else ""
    sev = "OK" if r["severity_ok"] else "LOW"
    print(f"  Case {r['id']:>2} [{status}]{hall}  severity={r['predicted_severity']}[{sev}]  "
          f"expected={r['expected']}  predicted={r['predicted']}")

with open("reports/eval_results.json", "w") as f:
    json.dump(results, f, indent=2)
print("\nSaved detailed results to reports/eval_results.json")