"""Run the installed PhishTrace on every test email and compare with expected.json.
Usage (from the project's virtual environment):  python check_expected.py
Add --show to print the findings of each email."""
import json, sys
from pathlib import Path
from phishtrace.analyzer import analyze_email
from phishtrace.config import load_config

here = Path(__file__).parent
exp = json.loads((here / "expected.json").read_text())
cfg, ok, show = load_config(), 0, "--show" in sys.argv
print(f"{'RESULT':6} {'EMAIL':58} {'VERDICT':11} SCORE  PROBLEM")
for name, want in exp.items():
    r = analyze_email((here / "eml" / name).read_bytes(), name, cfg)
    ids = {f.rule_id for f in r.findings}
    problems = []
    if r.verdict not in want["verdict_in"]:
        problems.append(f"verdict should be {'/'.join(want['verdict_in'])}")
    problems += [f"missing {x}" for x in want.get("rules_all", []) if x not in ids]
    problems += [f"unexpected {x}" for x in want.get("rules_none", []) if x in ids]
    ok += not problems
    print(f"{'PASS' if not problems else 'FAIL':6} {name:58} {r.verdict:11} {r.score:<5}  {'; '.join(problems)}")
    if show:
        print("       findings:", sorted((f.rule_id, f.points) for f in r.findings))
print(f"\n{ok}/{len(exp)} emails handled correctly")
