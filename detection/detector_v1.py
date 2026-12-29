
import subprocess
import statistics
from pathlib import Path

# Project directory
BASE_DIR = Path(__file__).resolve().parent.parent
CAPTURE_DIR = BASE_DIR / "captures"

# Experimental capture files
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

    print("\n" + "=" * 50)
    print("Capture:", filename)
    print("Matching packets:", len(timestamps))
    print("Unique source ports:", len(set(source_ports)))
    print("Total payload bytes:", sum(payload_sizes))

    if payload_sizes:
        print("Minimum payload:", min(payload_sizes))
        print("Maximum payload:", max(payload_sizes))
        print("Average payload:",
              round(statistics.mean(payload_sizes), 4))

    if intervals:
        print("Average interval:",
              round(statistics.mean(intervals), 4),
              "seconds")

        print("Interval standard deviation:",
              round(statistics.pstdev(intervals), 4),
              "seconds")

    print("=" * 50)


for filename in FILES:
    analyze_capture(filename)

