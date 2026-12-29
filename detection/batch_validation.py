
import csv
import io
import re
import runpy
import time
from pathlib import Path
from contextlib import redirect_stdout

BASE_DIR = Path(__file__).resolve().parent.parent
VALIDATION_DIR = BASE_DIR / "validation"
RESULTS_DIR = BASE_DIR / "results"

RESULTS_DIR.mkdir(exist_ok=True)

# Load the existing detector without displaying
# its original three-capture analysis.
with redirect_stdout(io.StringIO()):
    detector = runpy.run_path(
        str(BASE_DIR / "detection" / "detector.py")
    )

analyze_capture = detector["analyze_capture"]

results = []

for category in ["suspicious", "normal", "benign"]:
    for filepath in sorted(
        (VALIDATION_DIR / category).glob("*.pcapng")
    ):
        expected = (
            "Suspicious" if category == "suspicious"
            else "Normal"
        )

        output = io.StringIO()

        start = time.perf_counter()

        with redirect_stdout(output):
            analyze_capture(str(filepath.resolve()))

        elapsed = time.perf_counter() - start
        report = output.getvalue()

        score = int(re.search(
            r"Detection score:\s*(\d+)", report
        ).group(1))

        packets = int(re.search(
            r"Matching packets:\s*(\d+)", report
        ).group(1))

        predicted = (
            "Suspicious" if score == 5 else "Normal"
        )

        correct = expected == predicted

        results.append({
            "Filename": filepath.name,
            "Category": category,
            "Matching_Packets": packets,
            "Detection_Score": score,
            "Expected": expected,
            "Predicted": predicted,
            "Correct": correct,
            "Processing_Time": round(elapsed, 6)
        })

        print(
            f"{filepath.name:25} "
            f"Packets: {packets:3} | "
            f"Score: {score}/5 | "
            f"Predicted: {predicted:10} | "
            f"{'PASS' if correct else 'FAIL'}"
        )

output_file = RESULTS_DIR / "validation_results.csv"

with open(output_file, "w", newline="") as f:
    writer = csv.DictWriter(
        f,
        fieldnames=[
            "Filename",
            "Category",
            "Matching_Packets",
            "Detection_Score",
            "Expected",
            "Predicted",
            "Correct",
            "Processing_Time"
        ]
    )
    writer.writeheader()
    writer.writerows(results)

print("\n" + "=" * 65)
print("Total captures:", len(results))
print("Correct classifications:",
      sum(r["Correct"] for r in results))
print("Incorrect classifications:",
      sum(not r["Correct"] for r in results))
print("Results saved to:", output_file)

