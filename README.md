# Keylogger Detection Using Wireshark and System Monitoring

A defensive cybersecurity capstone project that identifies simulated keylogger-like network behavior through packet analysis, behavioral rules, and system monitoring.

**CSCI 401 – Cybersecurity Capstone II | John Jay College of Criminal Justice (CUNY) | December 2026**

## Overview

This project investigates whether simple behavioral indicators in network traffic can help distinguish periodic, small TCP transmissions from ordinary or benign traffic. A Python simulator sends **synthetic messages only** to a locally hosted receiver. Wireshark captures the traffic, TShark extracts packet features, and a Python detector classifies each capture with five behavioral rules.

No actual keylogger, malware, real keystrokes, or remote data collection is involved. All simulated TCP communications use IPv4 loopback (`127.0.0.1:8080`).

## Architecture

<p align="center">
  <img src="screenshots/Figure_00_Experimental_Topology.png" alt="Experimental topology showing synthetic sender, local receiver, host monitoring, Wireshark, TShark, Python detection, classification and evaluation" width="420">
</p>

The host-monitoring workflow uses Activity Monitor, `ps`, and `lsof` to manually correlate observed processes and connections. These observations provide supporting evidence; they are not automated inputs to the rule-based classifier.

## Tools and techniques

| Category | Technology |
| --- | --- |
| Network analysis | Wireshark, TShark, PCAPNG |
| Simulation | Python sockets, localhost TCP |
| Detection | Python, packet counts, payload statistics, inter-packet timing, source-port diversity |
| Host investigation | macOS Activity Monitor, `ps`, `lsof` |
| Evaluation | Confusion matrix, accuracy, precision, recall, F1-score, execution time |
| Visualization | Matplotlib |

The original experiments were performed on a MacBook with an Apple M2 processor and 16 GB RAM, using macOS, Python 3.15.2, and TShark 4.6.10.

## Detection method

TShark extracts the relative arrival time, TCP source port, and TCP payload length from each packet matching this display filter:

```text
tcp.dstport == 8080 && tcp.len > 0
```

The detector evaluates five conditions:

| Rule | Threshold |
| --- | --- |
| Repeated transmissions | At least 5 matching packets |
| Small payloads | Mean TCP payload length of 10–50 bytes |
| Regular frequency | Mean inter-packet interval of 2–4 seconds |
| Low timing variation | At least 2 intervals; population standard deviation below 0.5 seconds |
| Source-port diversity | At least 5 unique source ports |

Each matched rule contributes one point. The detector labels a capture **Suspicious only when all five rules match (5/5)**; otherwise it labels it Normal. Here, "Normal" means that the exact suspicious pattern was not detected, not that the traffic is guaranteed safe.

<details>
<summary>Original Wireshark evidence</summary>

The historical filtered capture shows periodic TCP transmissions to the local receiver.

![Filtered suspicious TCP packets in Wireshark](screenshots/Figure_02_Suspicious_Traffic.png)

Following a TCP stream confirms that the transmitted content was a synthetic test message, not captured keystrokes.

![Synthetic test data in the TCP stream](screenshots/Figure_03_TCP_Stream.png)

</details>

## Experimental results

The original lab evaluated 15 separately saved validation captures across three traffic categories.

| Category | Captures | Matching packets per capture | Detection score | Classification |
| --- | ---: | ---: | ---: | --- |
| Simulated suspicious | 5 | 20 | 5/5 | Suspicious |
| Normal baseline | 5 | 0 | 0/5 | Normal |
| Benign TCP | 5 | 3 | 1/5 | Normal |
| **Total** | **15** | **115 across the dataset** | — | **15/15 correct** |

| Metric | Observed result |
| --- | ---: |
| Accuracy | 100% |
| Precision | 100% |
| Recall | 100% |
| F1-score | 1.00 |
| False positives / false negatives | 0 / 0 |
| Mean processing time per validation capture | 0.088097 seconds |
| Mean total processing time across 8 separate trials | 0.3285 seconds |

These are **historical measurements on a small controlled synthetic dataset**, not estimates of real-world malware-detection performance. The two timing figures represent different measurements and depend on the original environment.

<p align="center">
  <img src="results/figures/confusion_matrix.png" alt="Confusion matrix: five true positives, ten true negatives, zero false positives and zero false negatives" width="48%">
  <img src="results/figures/detection_scores.png" alt="Average detection scores: suspicious five, normal zero, benign TCP one" width="48%">
</p>

<p align="center">
  <img src="results/figures/classification_performance.png" alt="Historical classification metrics: accuracy, precision, recall and F1-score all 100 percent" width="48%">
  <img src="results/figures/processing_time.png" alt="Historical total processing times across eight trials" width="48%">
</p>

Data: [validation results](results/validation_results.csv) · [performance metrics](results/performance_metrics.txt) · [timing trials](results/processing_time.csv) · [demonstration output](results/detection_results.txt).

## Reproduce the analysis

### 1. Prerequisites

- Python 3 and a terminal.
- Wireshark/TShark installed, with `tshark` available on your PATH. Wireshark is available from [wireshark.org](https://www.wireshark.org/).
- Matplotlib for regenerating the figures. The simulation and detection scripts otherwise use Python's standard library.

From the extracted or cloned repository root, verify your environment and install the plotting dependency:

```bash
python3 --version
tshark --version
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

The activation command above is for macOS/Linux. On Windows PowerShell, use `.venv\Scripts\Activate.ps1` instead. Offline capture analysis does not require running the simulation or starting a live network capture.

### 2. Analyze the three demonstration captures

```bash
python detection/detector.py
```

Expected matching counts and scores: suspicious 20 and 5/5; normal 0 and 0/5; benign TCP 3 and 1/5.

### 3. Run the batch validation and evaluation

```bash
python detection/batch_validation.py
python detection/evaluate.py
python detection/visualize.py
```

The batch script writes `results/validation_results.csv`, the evaluation script writes `results/performance_metrics.txt`, and the visualization script regenerates charts in `results/figures/`. Rerunning these commands overwrites those outputs with the new run's results and timings; work in a copy if you want to preserve the original measurements. The processing-time plot uses the historical eight-trial `results/processing_time.csv`, which is not regenerated automatically.

### 4. Optional: simulate your own local traffic

Run only on a machine you own or are authorized to use. Do not collect real keystrokes or capture other people's traffic.

1. Open Wireshark, choose the loopback interface (`lo0` on macOS), and use the **capture** filter `tcp port 8080 and host 127.0.0.1` before starting.
2. In a terminal at the repository root, run `python simulation/receiver.py`.
3. In a second terminal, run `python simulation/sender.py`. The sender transmits 20 synthetic messages, approximately three seconds apart.
4. Stop the receiver with Ctrl+C when the sender completes. Stop the Wireshark capture.
5. Apply the display filter `tcp.dstport == 8080 && tcp.len > 0` to inspect the test packets. Save the capture under a new filename outside the tracked repository, or replace the sample capture only in a disposable copy if testing the detector.

## Repository structure

```text
keylogger-detection-wireshark/
├── captures/                 # Three privacy-filtered demonstration captures
├── detection/
│   ├── detector.py           # Final five-rule detection engine
│   ├── detector_v1.py        # Earlier statistical feature-analysis prototype
│   ├── batch_validation.py   # Processes the 15 validation captures
│   ├── evaluate.py           # Calculates classification and timing metrics
│   └── visualize.py          # Generates the evaluation figures
├── results/
│   ├── figures/              # Confusion matrix and performance charts
│   ├── capture_publication_audit.csv
│   ├── detection_results.txt
│   ├── performance_metrics.txt
│   ├── processing_time.csv
│   └── validation_results.csv
├── screenshots/              # Selected original lab evidence
├── simulation/
│   ├── receiver.py
│   └── sender.py
├── validation/
│   ├── benign/               # 5 benign TCP captures
│   ├── normal/               # 5 normal baseline captures
│   └── suspicious/           # 5 simulated suspicious captures
├── .gitignore
├── requirements.txt
└── README.md
```

## Dataset privacy and reproducibility

The repository contains **publication-filtered copies** of the original captures. Unrelated background packets and original PCAPNG metadata were removed; the packet block timestamps were rebased while preserving intervals between retained packets. The retained TCP traffic contains only verified local test messages and their connection traffic. The retained local ICMP echo packets have zeroed payloads and updated ICMP checksums. Three baseline files are valid empty captures after background traffic removal and thus retain the intended zero matching-packet result.

An independent packet-level comparison confirmed that all 18 capture files preserve the detector's matching-packet feature sequences (relative intervals, source ports and TCP payload lengths). All 15 historical validation scores and classifications remain consistent with the filtered files. The [publication audit](results/capture_publication_audit.csv) records the original, published, and removed packet counts. A full TShark rerun on the publication-filtered copies is still recommended.

The published screenshots and results describe the **original lab experiment**, so historical frame numbers, total packet counts, timestamps and timing metrics may differ from a new analysis of the filtered files. The original unfiltered captures, terminal screenshots containing personal details, and academic submission are not included.

## Limitations and improvements

- The experiment uses deliberately simulated behavior, a single destination port, and a small dataset.
- The exact five-rule threshold is specific to this demonstration and may miss different types of suspicious activity.
- Benign traffic may sometimes exhibit similar statistical patterns outside the lab.
- Host evidence was reviewed manually; automated endpoint correlation was not implemented.
- The detector analyzes saved captures, not a real-time enterprise network.

Future work could evaluate larger and more diverse datasets, use configurable thresholds, automate host-event correlation, and integrate detection alerts with a SIEM.

## Team and contribution

Group 5, CSCI 401 Cybersecurity Capstone II:

- **Saroj Subedi** — experimental implementation and validation (Section 3 of the capstone report): synthetic network simulation, packet capture and analysis, rule-based detection experiments, validation, and performance evaluation.
- Carlos Cabassa Guridy — project team member.
- Mamadou Coulibaly — project team member.

This work was completed as a collaborative academic project. The repository documents the lab and credits the project team; it does not claim that the entire group project was an individual effort.

## Responsible use

Designed for defensive cybersecurity education and authorized local experimentation only. The project does not record keyboard input or deploy malware. No open-source license is specified pending contributor approval.
