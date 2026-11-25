#!/usr/bin/env python3
"""Find and analyze the Gemini EML file."""

import os
from phishtrace.analyzer import analyze_email
from phishtrace.config import load_config
from phishtrace.report import render_console
import json

# Search for the file
downloads = r"C:\Users\ADMIN\Downloads"
target_files = []
for f in os.listdir(downloads):
    if f.endswith('.eml') and 'gemini' in f.lower():
        target_files.append(os.path.join(downloads, f))

if not target_files:
    # Try any .eml file
    for f in os.listdir(downloads):
        if f.endswith('.eml'):
            target_files.append(os.path.join(downloads, f))

if not target_files:
    print("No .eml files found in Downloads")
    exit(1)

print(f"Found {len(target_files)} file(s):")
for f in target_files:
    print(f"  {f}")

# Analyze the first one (or all)
config = load_config()

for eml_path in target_files[:1]:  # Just analyze the first match
    print(f"\n{'='*60}")
    print(f"ANALYZING: {eml_path}")
    print(f"{'='*60}")
    
    with open(eml_path, 'rb') as f:
        raw = f.read()
    
    result = analyze_email(raw, os.path.basename(eml_path), config)
    
    # Console output
    render_console(result)
    
    # JSON output
    print("\n\n=== JSON OUTPUT ===")
    output = {
        "verdict": result.verdict,
        "score": result.score,
        "raw_score": result.raw_score,
        "findings": [{"rule_id": f.rule_id, "points": f.points, "detail": f.detail} for f in result.findings],
        "iocs": [{"type": i.type, "value": i.value, "hunt": i.hunt, "note": i.note} for i in result.iocs],
        "splunk_queries": result.splunk_queries.get('queries', []),
        "mitre_techniques": result.mitre_summary
    }
    print(json.dumps(output, indent=2))