#!/usr/bin/env python3
"""Fix the scoring.py file to check auth_trust before applying mitigations."""
import re

# Read scoring.py
with open(r"C:\Users\ADMIN\Desktop\phishtrace\src\phishtrace\scoring.py", "r") as f:
    content = f.read()

# Find and update _score_mitigations function
old_pattern = r'(def _score_mitigations\(signals: dict\[str, Any\], config: Config\) -> list\[Finding\]:\s*"""Create visible mitigating findings that lower the score\."""\s*findings: list\[Finding\] = \[\]\s*auth = signals\.get\("auth", \{\}\)\s*alignment = signals\.get\("alignment", \{\}\)\s*dmarc_pass = str\(auth\.get\("dmarc", ""\)\)\.lower\(\) == "pass")'

def replacer(match):
    before = match.group(0)
    return before + '\n    auth_trust = signals.get("auth_trust", "unverified")'

content = re.sub(old_pattern, replacer, content)

# Update the DMARC mitigation condition
old_dmarc = '''    if dmarc_pass and alignment.get("dmarc_aligned"):
        findings.append('''
new_dmarc = '''    if dmarc_pass and alignment.get("dmarc_aligned"):
        # Only apply DMARC_aligned mitigation if auth was verified by receiving server
        if auth_trust == "verified":
            findings.append('''

content = content.replace(old_dmarc, new_dmarc)

with open(r"C:\Users\ADMIN\Desktop\phishtrace\src\phishtrace\scoring.py", "w") as f:
    f.write(content)
print("Updated scoring.py")