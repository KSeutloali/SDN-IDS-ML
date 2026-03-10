#!/usr/bin/env python
import subprocess
import time
import sys

def run_mininet_command(cmd, host="h1"):
    """Run command in Mininet host"""
    full_cmd = f"sudo mn --exec '{host} {cmd}'"
    subprocess.run(full_cmd, shell=True)

def test_feature(feature_name, attack_cmd, wait_time=5):
    """Test a specific feature"""
    print(f"\n{'='*60}")
    print(f"TESTING: {feature_name}")
    print(f"{'='*60}")
    
    # Run attack
    print(f"Running: {attack_cmd}")
    run_mininet_command(attack_cmd)
    
    # Wait for detection
    time.sleep(wait_time)
    
    print("Check controller logs for detection...")

# Test sequence
tests = [
    ("Port Scan Detection", "nmap -sS -p 1-15 10.0.0.2"),
    ("SYN Flood Detection", "hping3 -S -p 80 --flood -c 200 10.0.0.2"),
    ("ICMP Flood Detection", "hping3 -1 --flood -c 300 10.0.0.2"),
    ("Sensitive Port Monitoring", "nmap -p 22,23,445 10.0.0.2"),
    ("ICMP Rate Limiting", "ping -c 30 -i 0.05 10.0.0.2"),
]

for test_name, attack_cmd in tests:
    test_feature(test_name, attack_cmd)
    time.sleep(2)  # Wait between tests