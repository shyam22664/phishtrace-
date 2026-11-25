#!/usr/bin/env python3
"""Update scoring.py to check auth_trust before applying mitigations."""
import re

# Read scoring.py
with open(r"C:\Users\ADMIN\Desktop\phishtrace\src\phishtrace\scoring.py", "r") as f:
    content = f.read()

# Find and update _score_mitigations function
old_func = '''def _score_mitigations(signals: dict[str, Any], config: Config) -> list[Finding]:
    """Create visible mitigating findings that lower the score."""
    findings: list[Finding] = []
    auth = signals.get("auth", {})
    alignment = signals.get("alignment", {})
    dmarc_pass = str(auth.get("dmarc", "")).lower() == "pass"

    if dmarc_pass and alignment.get("dmarc_aligned"):
        findings.append(
            make_finding(
                config,
                "MIT_DMARC_ALIGNED_PASS",
                "DMARC passed and the authenticated domain is aligned with From",
            )
        )'''

new_func = '''def _score_mitigations(signals: dict[str, Any], config: Config) -> list[Finding]:
    """Create visible mitigating findings that lower the score."""
    findings: list[Finding] = []
    auth = signals.get("auth", {})
    alignment = signals.get("alignment", {})
    dmarc_pass = str(auth.get("dmarc", "")).lower() == "pass"
    auth_trust = signals.get("auth_trust", "unverified")

    if dmarc_pass and alignment.get("dmarc_aligned"):
        # Only apply DMARC_aligned mitigation if auth was verified by receiving server
        if auth_trust == "verified":
            findings.append(
                make_finding(
                    config,
                    "MIT_DMARC_ALIGNED_PASS",
                    "DMARC passed and the authenticated domain is aligned with From",
                )
            )'''

content = content.replace(old_func, new_func)

with open(r"C:\Users\ADMIN\Desktop\phishtrace\src\phishtrace\scoring.py", "w") as f:
    f.write(content)
print("Updated scoring.py")