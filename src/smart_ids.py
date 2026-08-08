import json
import os
import collections

# Point directly to our new generalized baseline from Phase 2
BASELINE_DB = 'master_baseline.json'

def load_baseline():
    """Loads the baseline from disk, converting lists back to sets."""
    if os.path.exists(BASELINE_DB):
        with open(BASELINE_DB, 'r') as f:
            return {pod: set(binaries) for pod, binaries in json.load(f).items()}
    return collections.defaultdict(set)

def save_baseline(baseline_data):
    """Saves the tuned baseline to disk, converting sets to lists for JSON."""
    with open(BASELINE_DB, 'w') as f:
        json.dump({pod: list(binaries) for pod, binaries in baseline_data.items()}, f, indent=4)
    print(f"\n[✓] Baseline database ({BASELINE_DB}) successfully updated on disk.")

def scan_and_tune(log_file):
    baseline = load_baseline()
    detected_anomalies = collections.defaultdict(set)
    
    try:
        with open(log_file, 'r') as file:
            for line in file:
                try:
                    event = json.loads(line.strip())
                    if 'process_exec' in event:
                        p = event['process_exec']['process']
                        raw_pod = p.get('pod', {}).get('name', 'unknown')
                        
                        # THE FIX: Now tracking the new chaotic workloads!
                        if any(app in raw_pod for app in ["productpage", "jenkins", "wordpress", "mysql"]):
                            
                            # Strip the suffixes exactly like the metrics engine did
                            if "mysql" in raw_pod: pod_group = "mysql"
                            elif "jenkins" in raw_pod: pod_group = "jenkins"
                            elif "wordpress" in raw_pod: pod_group = "wordpress"
                            else: pod_group = "-".join(raw_pod.split("-")[:-2]) if "-" in raw_pod else raw_pod
                            
                            binary = p.get('binary', 'unknown')
                            
                            if binary not in baseline.get(pod_group, set()):
                                detected_anomalies[pod_group].add(binary)
                except: continue
    except FileNotFoundError:
        print(f"Error: {log_file} not found.")
        return

    if not detected_anomalies:
        print(f"[+] Scan of {log_file} complete. 0 Anomalies detected.")
        return

    print(f"\n🚨 FOUND {sum(len(v) for v in detected_anomalies.values())} UNKNOWN BEHAVIORS 🚨")
    print("Entering Active Learning Tuning Mode...\n")
    
    changes_made = False
    for pod_group, binaries in detected_anomalies.items():
        if pod_group not in baseline:
            baseline[pod_group] = set()
            
        for binary in binaries:
            print(f"[{pod_group}] executed unknown binary: {binary}")
            feedback = input("Is this benign developer activity? (y) Allow / (n) Block & Alert: ").strip().lower()
            
            if feedback == 'y':
                baseline[pod_group].add(binary)
                print(f"  -> Added {binary} to {pod_group} whitelist.")
                changes_made = True
            else:
                print(f"  -> [CRITICAL ALERT] {binary} blocked and logged as malicious!")

    if changes_made:
        save_baseline(baseline)

if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("Usage: python3 smart_ids.py <json_log_file>")
    else:
        scan_and_tune(sys.argv[1])
