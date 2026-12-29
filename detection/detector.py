
import subprocess
import statistics
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
CAPTURE_DIR = BASE_DIR / "captures"

FILES = [
    "suspicious_traffic.pcapng",
    "normal_traffic.pcapng",
    "benign_tcp_traffic.pcapng"
]


def analyze_capture(filename):
    filepath = CAPTURE_DIR / filename

    command = [
        "tshark",
        "-r", str(filepath),
        "-Y", "tcp.dstport == 8080 && tcp.len > 0",
        "-T", "fields",
        "-e", "frame.time_relative",
        "-e", "tcp.srcport",
        "-e", "tcp.len"
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=True
    )

    timestamps = []
    source_ports = []
    payload_sizes = []

    for line in result.stdout.splitlines():
        fields = line.split("\t")

        if len(fields) == 3:
            timestamps.append(float(fields[0]))
            source_ports.append(int(fields[1]))
            payload_sizes.append(int(fields[2]))

    intervals = [
        timestamps[i] - timestamps[i - 1]
        for i in range(1, len(timestamps))
    ]

    packet_count = len(timestamps)
    unique_ports = len(set(source_ports))

    avg_payload = (
        statistics.mean(payload_sizes)
        if payload_sizes else 0
    )

    avg_interval = (
        statistics.mean(intervals)
        if intervals else 0
    )

    interval_std = (
        statistics.pstdev(intervals)
        if intervals else 0
    )

    rules = {
        "Repeated transmissions":
            packet_count >= 5,

        "Small payload size":
            10 <= avg_payload <= 50,

        "Regular transmission frequency":
            bool(intervals) and 2 <= avg_interval <= 4,

        "Low timing variation":
            len(intervals) >= 2 and interval_std < 0.5,

        "Multiple source ports":
            unique_ports >= 5
    }

    score = sum(rules.values())

    print("\n" + "=" * 55)
    print("Capture:", filename)
    print("Matching packets:", packet_count)
    print("Unique source ports:", unique_ports)
    print("Total payload bytes:", sum(payload_sizes))
    print("Average payload:", round(avg_payload, 4))
    print("Average interval:",
          round(avg_interval, 4) if intervals else "N/A")
    print("Interval standard deviation:",
          round(interval_std, 4) if intervals else "N/A")

    print("\nDETECTION RULE RESULTS")

    for rule, passed in rules.items():
        status = "MATCH" if passed else "NO MATCH"
        print(f"{rule}: {status}")

    print("\nDetection score:", score, "/ 5")

    if score == 5:
        print("ALERT: Suspicious traffic pattern detected")
    else:
        print("RESULT: No suspicious pattern detected")

    print("=" * 55)


for filename in FILES:
    analyze_capture(filename)

