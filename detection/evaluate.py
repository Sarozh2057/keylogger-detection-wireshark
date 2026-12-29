
import csv
import statistics
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
RESULTS_DIR = BASE_DIR / "results"

with open(RESULTS_DIR / "validation_results.csv") as f:
    rows = list(csv.DictReader(f))

tp = tn = fp = fn = 0
times = []

for row in rows:
    actual = row["Expected"]
    predicted = row["Predicted"]

    if actual == "Suspicious":
        if predicted == "Suspicious":
            tp += 1
        else:
            fn += 1
    else:
        if predicted == "Normal":
            tn += 1
        else:
            fp += 1

    times.append(float(row["Processing_Time"]))

def divide(a, b):
    return a / b if b else 0

accuracy = divide(tp + tn, tp + tn + fp + fn)
precision = divide(tp, tp + fp)
recall = divide(tp, tp + fn)
f1 = divide(2 * precision * recall, precision + recall)
fpr = divide(fp, fp + tn)
fnr = divide(fn, fn + tp)

report = f"""
KEYLOGGER DETECTION PERFORMANCE EVALUATION
==========================================

Total captures: {len(rows)}

CONFUSION MATRIX
True Positives: {tp}
True Negatives: {tn}
False Positives: {fp}
False Negatives: {fn}

PERFORMANCE METRICS
Accuracy: {accuracy:.2%}
Precision: {precision:.2%}
Recall: {recall:.2%}
F1-score: {f1:.2%}
False Positive Rate: {fpr:.2%}
False Negative Rate: {fnr:.2%}

PROCESSING TIME
Average: {statistics.mean(times):.6f} seconds
Minimum: {min(times):.6f} seconds
Maximum: {max(times):.6f} seconds
Standard deviation: {statistics.pstdev(times):.6f} seconds
"""

print(report)

output = RESULTS_DIR / "performance_metrics.txt"
output.write_text(report)

print("Results saved to:", output)

