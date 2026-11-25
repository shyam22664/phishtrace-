#!/usr/bin/env python3
"""Generate individual reports for each .eml in the test directory."""
import os
import sys
from pathlib import Path

# Setup paths
PROJECT = r"C:\Users\ADMIN\Desktop\phishtrace"
sys.path.insert(0, os.path.join(PROJECT, "src"))
os.chdir(PROJECT)

from phishtrace.analyzer import analyze_email
from phishtrace.config import load_config
from phishtrace.report import render_console

def generate_reports():
    config = load_config()
    target_dir = os.path.join(PROJECT, "tests", "temp_unzip")
    output_file = os.path.join(PROJECT, "individual_reports.txt")
    
    eml_files = [f for f in os.listdir(target_dir) if f.lower().endswith(".eml")]
    
    with open(output_file, "w", encoding="utf-8") as f:
        for filename in eml_files:
            file_path = os.path.join(target_dir, filename)
            f.write(f"--- REPORT: {filename} ---\n")
            try:
                with open(file_path, "rb") as handle:
                    raw = handle.read()
                result = analyze_email(raw, filename, config)
                
                # Capture console report
                from io import StringIO
                import contextlib
                
                buf = StringIO()
                with contextlib.redirect_stdout(buf):
                    render_console(result, config)
                
                f.write(buf.getvalue())
            except Exception as e:
                f.write(f"ERROR: Could not analyze {filename}: {e}\n")
            f.write("\n\n")
    print(f"Individual reports generated at: {output_file}")

if __name__ == "__main__":
    generate_reports()