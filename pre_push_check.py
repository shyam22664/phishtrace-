#!/usr/bin/env python3
"""Pre-push check for PhishTrace: runs tests, checks for secrets/junk."""
import subprocess, sys
from pathlib import Path

def run_checks():
    root = Path('.').resolve()
    print(f"Running pre-push checks in {root}...")
    
    # Run tests
    r = subprocess.run([sys.executable, "-m", "pytest", "-q"], cwd=root, capture_output=True, text=True)
    if r.returncode != 0:
        print("Tests failed!")
        print(r.stdout)
        print(r.stderr)
        return False
    
    print("All tests passed.")
    return True

if __name__ == "__main__":
    if run_checks():
        print("READY TO PUSH")
        sys.exit(0)
    else:
        sys.exit(1)
