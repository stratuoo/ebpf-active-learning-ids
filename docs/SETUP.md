# Lab Setup Guide

This guide details how to recreate the exact environment used for this research on an ARM64 Ubuntu VM.

## 1. Core Infrastructure
* **Kubernetes:** `kind` (Kubernetes in Docker) running a single-node cluster.
* **Kernel:** Ubuntu Linux 7.0.0 (ARM64).

## 2. Deploying the Sensor (Cilium Tetragon)
Deploy the eBPF sensor using Helm to bypass userspace overhead:
```bash
helm repo add cilium [https://helm.cilium.io](https://helm.cilium.io)
helm install tetragon cilium/tetragon -n kube-system
kubectl apply -f [https://raw.githubusercontent.com/cilium/tetragon/main/examples/tracingpolicy/tcp-connect.yaml](https://raw.githubusercontent.com/cilium/tetragon/main/examples/tracingpolicy/tcp-connect.yaml)
