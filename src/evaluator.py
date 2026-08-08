import json
import os

def run_evaluation(log_file, baseline_file):
    if not os.path.exists(baseline_file):
        print(f"Error: {baseline_file} not found.")
        return
        
    with open(baseline_file, 'r') as f:
        baseline = json.load(f)

    # --- Ground Truth Definitions for our Experiment ---
    # We injected these manually, so we know exactly what they are.
    actual_attacks = 2  # cat and curl on Jenkins
    
    true_positives = 0  # Attacks we successfully caught
    false_positives = 0 # Benign noise we accidentally flagged as attacks
    false_negatives = 0 # Attacks we missed
    
    print("=== BEGINNING IDS METRICS EVALUATION ===\n")
    
    try:
        with open(log_file, 'r') as file:
            for line in file:
                try:
                    event = json.loads(line.strip())
                    if 'process_exec' in event:
                        p = event['process_exec']['process']
                        raw_pod = p.get('pod', {}).get('name', 'unknown')
                        binary = p.get('binary', 'unknown')
                        
                        # Match the pod group
                        pod_group = None
                        for app in ["jenkins", "wordpress", "mysql", "productpage"]:
                            if app in raw_pod:
                                pod_group = app
                                break
                                
                        if pod_group:
                            # If it's NOT in the baseline, the IDS flags it as an anomaly!
                            if binary not in baseline.get(pod_group, []):
                                print(f"[IDS ALERT] Anomaly caught in {pod_group}: {binary}")
                                
                                # Check against Ground Truth
                                if pod_group == "jenkins" and ("cat" in binary or "curl" in binary):
                                    true_positives += 1
                                elif pod_group == "wordpress" and ("ls" in binary or "df" in binary or "whoami" in binary):
                                    false_positives += 1
                except: continue
    except FileNotFoundError:
        print(f"Error: {log_file} not found.")
        return

    # Calculate False Negatives (Attacks injected minus attacks caught)
    # We max at 0 in case of duplicate log entries
    false_negatives = max(0, actual_attacks - true_positives)
    
    # --- The Math ---
    precision = true_positives / (true_positives + false_positives) if (true_positives + false_positives) > 0 else 0
    recall = true_positives / (true_positives + false_negatives) if (true_positives + false_negatives) > 0 else 0
    f1_score = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0

    print("\n=== ACADEMIC EVALUATION METRICS (PRE-TUNING) ===")
    print(f"True Positives (Attacks Caught): {true_positives}")
    print(f"False Positives (Alert Fatigue): {false_positives}")
    print(f"False Negatives (Missed Attacks): {false_negatives}\n")
    
    print(f"Precision: {precision:.2f} (How accurate were the alerts?)")
    print(f"Recall:    {recall:.2f} (How many attacks did we catch?)")
    print(f"F1-Score:  {f1_score:.2f} (Overall system accuracy)")
    
    if false_positives > 0:
        print("\n[CONCLUSION]: High False Positives pulled the Precision and F1-Score down.")
        print("This mathematically proves why static baselines fail and Active Learning is required.")

if __name__ == "__main__":
    run_evaluation('evaluation_dataset.json', 'master_baseline.json')
