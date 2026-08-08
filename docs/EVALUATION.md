
# Evaluation Guide

Follow these steps to replicate the metric calculations (Precision, Recall, F1-Score) and network correlation reported in the manuscript.

## 1. Calculating IDS Metrics (Gap #1)
The `evaluator.py` script compares the simulated attack data against the machine-learned baseline.

**Command:**
```bash
python3 src/evaluator.py

Expected Output:

False Positives: 0

Precision: 1.00

Recall: 1.00

F1-Score: 1.00

2. Tracing Lateral Movement 
The network_correlator.py script links raw socket initialization to process lineage.

Command:
python3 src/network_correlator.py datasets/isolated_attack.json

Expected Output:
The script outputs a Critical Incident Report identifying /usr/bin/curl executing inside the jenkins pod and targeting the mysql service on port 3306.
