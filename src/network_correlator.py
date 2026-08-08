import json
import sys

def correlate_network_events(log_file):
    print("=== LATERAL MOVEMENT & NETWORK CONTEXT REPORT ===\n")
    
    try:
        with open(log_file, 'r') as f:
            for line in f:
                try:
                    event = json.loads(line.strip())
                    
                    # Look for kprobe events on tcp_connect
                    if 'process_kprobe' in event:
                        kprobe = event['process_kprobe']
                        if kprobe.get('function_name') == 'tcp_connect':
                            process = kprobe.get('process', {})
                            parent = kprobe.get('parent', {})
                            
                            pod_name = process.get('pod', {}).get('name', 'Unknown Pod')
                            binary = process.get('binary', 'Unknown Binary')
                            args = process.get('arguments', '')
                            parent_binary = parent.get('binary', 'Unknown Parent')
                            
                            # Parse socket details
                            sock_args = kprobe.get('args', [])
                            if sock_args and 'sock_arg' in sock_args[0]:
                                sock = sock_args[0]['sock_arg']
                                saddr = sock.get('saddr')
                                daddr = sock.get('daddr')
                                dport = sock.get('dport')
                                
                                print(f"🚨 [LATERAL MOVEMENT DETECTED]")
                                print(f"  • Origin Pod:      {pod_name}")
                                print(f"  • Process Lineage: {parent_binary} ➔ {binary} {args}")
                                print(f"  • Socket Connection: {saddr} ➔ {daddr}:{dport}")
                                
                                if dport == 3306:
                                    print(f"  • Threat Severity: CRITICAL (Unauthorized Database Probe Detected!)\n")
                                else:
                                    print(f"  • Threat Severity: MEDIUM (Outbound Connection Attempt)\n")
                except Exception:
                    continue
    except FileNotFoundError:
        print(f"Error: File {log_file} not found.")

if __name__ == "__main__":
    target_file = sys.argv[1] if len(sys.argv) > 1 else 'network_noise.json'
    correlate_network_events(target_file)

