"""Run: python -m evaluation.evaluation_report
Tests the WHOLE system. 'Suspicious' or 'Malicious' counts as detected."""
import csv
from pathlib import Path

from detection.risk_engine import analyse

folder = Path(__file__).parent
with open(folder / "test_cases.csv", newline="", encoding="utf-8") as f:
    rows = list(csv.DictReader(f))

counts = {"TP": 0, "TN": 0, "FP": 0, "FN": 0}
mistakes = []
for row in rows:
    result = analyse(row["type"], row["text"])
    bad, flagged = row["expected"] == "bad", result["label"] != "Safe"
    key = ("T" if bad == flagged else "F") + ("P" if flagged else "N")
    counts[key] += 1
    if bad != flagged:
        mistakes.append(f"- {key} [{row['type']}] {row['text']} -> {result['label']}")

tp, tn, fp, fn = (counts[k] for k in ("TP", "TN", "FP", "FN"))
report = "\n".join([
    "# Evaluation report",
    f"Test cases: {len(rows)} (small hand-written set, not a real-world benchmark)",
    f"- Accuracy: {(tp + tn) / len(rows):.1%}",
    f"- False positive rate: {fp / max(fp + tn, 1):.1%}",
    f"- False negative rate: {fn / max(fn + tp, 1):.1%}",
    f"- TP {tp}, TN {tn}, FP {fp}, FN {fn}",
    "", "## Mistakes", *(mistakes or ["None on this set"])])
(folder / "report.md").write_text(report + "\n", encoding="utf-8")
print(report)
