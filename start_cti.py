#!/usr/bin/env python3
"""
Quick start script for the CTI system
"""
import subprocess
import time
import sys

def check_docker():
    """Check if Docker is running"""
    try:
        subprocess.run(["docker", "ps"], check=True, capture_output=True)
        return True
    except:
        return False

def main():
    print("=" * 60)
    print("Automated CTI System - Quick Start")
    print("=" * 60)
    
    if not check_docker():
        print("[!] Docker is not running. Please start Docker first.")
        sys.exit(1)
    
    print("\n[*] Starting Docker services...")
    subprocess.run(["docker-compose", "up", "-d"])
    
    print("\n[*] Waiting for services to be ready...")
    time.sleep(15)
    
    print("\n[*] Starting CTI pipeline...")
    print("[*] Press Ctrl+C to stop\n")
    
    try:
        from cti_pipeline import run_cti_pipeline
        run_cti_pipeline()
    except KeyboardInterrupt:
        print("\n[*] Stopping services...")
        subprocess.run(["docker-compose", "stop"])

if __name__ == "__main__":
    main()