#!/usr/bin/env python3
"""Analyze the Gemini web EML file with PhishTrace."""

from phishtrace.analyzer import analyze_email
from phishtrace.config import load_config
import json
import sys

def main():
    config = load_config()
    eml_path = r"C:\Users\ADMIN\Downloads\You're now using Gemini on web.eml"
    
    try:
        with open(eml_path, 'rb') as f:
            raw = f.read()
    except FileNotFoundError:
        print(f"File not found: {eml_path}")
        sys.exit(1)
    
    result = analyze_email(raw, "gemini_web.eml", config)
    
    # Print console report
    from phishtrace.report import render_console
    render_console(result)
    
    # Also output JSON for complete results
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

if __name__ == "__main__":
    main()