
import csv
import statistics
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

BASE_DIR = Path(__file__).resolve().parent.parent
RESULTS_DIR = BASE_DIR / "results"
FIGURES_DIR = RESULTS_DIR / "figures"

FIGURES_DIR.mkdir(exist_ok=True)

with open(RESULTS_DIR / "validation_results.csv") as f:
    rows = list(csv.DictReader(f))

with open(RESULTS_DIR / "processing_time.csv") as f:
    timing = list(csv.DictReader(f))

plt.rcParams.update({
    "font.size": 12,
    "figure.figsize": (8, 5)
})

def save_figure(filename):
    plt.tight_layout()
    plt.savefig(
        FIGURES_DIR / filename,
        dpi=300,
        bbox_inches="tight"
    )
    plt.close()
    print("Saved:", filename)

# Calculate classification results

tp = sum(
    r["Expected"] == "Suspicious"
    and r["Predicted"] == "Suspicious"
    for r in rows
)

tn = sum(
    r["Expected"] == "Normal"
    and r["Predicted"] == "Normal"
    for r in rows
)

fp = sum(
    r["Expected"] == "Normal"
    and r["Predicted"] == "Suspicious"
    for r in rows
)

fn = sum(
    r["Expected"] == "Suspicious"
    and r["Predicted"] == "Normal"
    for r in rows
)

# Graph 1: Confusion matrix

matrix = [[tp, fn], [fp, tn]]

plt.figure()
plt.imshow(matrix, cmap="Blues")
plt.colorbar(label="Number of captures")

plt.xticks([0, 1], ["Suspicious", "Normal"])
plt.yticks([0, 1], ["Suspicious", "Normal"])

for i in range(2):
    for j in range(2):
        plt.text(
            j, i, matrix[i][j],
            ha="center",
            va="center",
            fontsize=22,
            color="white" if matrix[i][j] > 5 else "black"
        )

plt.xlabel("Predicted classification")
plt.ylabel("Actual classification")
plt.title("Confusion Matrix")

save_figure("confusion_matrix.png")

# Graph 2: Detection scores

categories = ["suspicious", "normal", "benign"]

scores = [
    statistics.mean(
        int(r["Detection_Score"])
        for r in rows
        if r["Category"] == category
    )
    for category in categories
]

plt.figure()

bars = plt.bar(
    ["Suspicious", "Normal", "Benign TCP"],
    scores
)

plt.bar_label(bars, fmt="%.1f")
plt.ylim(0, 6)
plt.ylabel("Average detection score")
plt.title("Detection Scores by Traffic Category")
plt.grid(axis="y", alpha=0.25)

save_figure("detection_scores.png")

# Graph 3: Classification performance

def divide(a, b):
    return a / b if b else 0

accuracy = divide(tp + tn, len(rows))
precision = divide(tp, tp + fp)
recall = divide(tp, tp + fn)
f1 = divide(2 * precision * recall, precision + recall)

metrics = [
    accuracy * 100,
    precision * 100,
    recall * 100,
    f1 * 100
]

plt.figure()

bars = plt.bar(
    ["Accuracy", "Precision", "Recall", "F1-score"],
    metrics
)

plt.bar_label(bars, fmt="%.1f%%")
plt.ylim(0, 115)
plt.ylabel("Performance (%)")
plt.title("Classification Performance")
plt.grid(axis="y", alpha=0.25)

save_figure("classification_performance.png")

# Graph 4: Processing time across eight trials

trials = [int(r["Trial"]) for r in timing]
times = [float(r["Total_Time"]) for r in timing]

average_time = statistics.mean(times)

plt.figure()

plt.plot(
    trials,
    times,
    marker="o",
    linewidth=2,
    label="Processing time"
)

plt.axhline(
    average_time,
    linestyle="--",
    label=f"Mean: {average_time:.4f} s"
)

plt.xticks(trials)
plt.xlabel("Trial number")
plt.ylabel("Total processing time (seconds)")
plt.title("Processing Time Across Eight Trials")
plt.grid(alpha=0.25)
plt.legend()

save_figure("processing_time.png")

print("\nAll four graphs generated successfully.")
print("Figures folder:", FIGURES_DIR)

