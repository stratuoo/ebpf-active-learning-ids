# Dynamic eBPF Intrusion Detection via Active Learning in Stateful Kubernetes Environments

This repository contains the source code, raw kernel telemetry, and evaluation datasets used to demonstrate how an Active Learning eBPF Intrusion Detection System (IDS) eliminates alert fatigue and maps network context in complex microservice architectures. 

Traditional static-rule engines (like Falco) suffer from high false-positive rates and kernel friction in CI/CD environments. This project proves empirically that a feedback-driven eBPF baseline (using Cilium Tetragon) can achieve a 1.00 F1-Score while tracing raw TCP/IP sockets for lateral movement context.

## Repository Layout
* **`src/`**: Python engines for anomaly detection, metrics calculation, and network correlation.
* **`datasets/`**: Raw JSON eBPF telemetry captured directly from the Linux kernel.
* **`manifests/`**: Kubernetes YAML files for the chaotic testing workloads.
* **`docs/`**: Comprehensive guides for recreating the lab and evaluating the metrics.

## Documentation
* [Lab Setup Guide](docs/SETUP.md)
* [Evaluation & Replication Guide](docs/EVALUATION.md)
* [Dataset Architecture](docs/DATASETS.md)

## Author
**Adil Hameed K P**

