# <div align="center">🛡️ PhishTrace</div>

<div align="center">
  <b>Explainable Phishing Email Static Analysis for SOC Analysts</b><br>
  <i>Python • Splunk • MITRE ATT&CK • Sysmon • Windows Event Logs</i>
</div>

<div align="center">

[![Python](https://img.shields.io/badge/Language-Python-blue?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![Splunk](https://img.shields.io/badge/SIEM-Splunk-blueviolet?style=for-the-badge&logo=splunk&logoColor=white)](https://splunk.com)
[![MITRE ATT&CK](https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-red?style=for-the-badge)](https://attack.mitre.org)
[![Sysmon](https://img.shields.io/badge/Tool-Sysmon-green?style=for-the-badge)](https://learn.microsoft.com/en-us/sysinternals/sysmon)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

</div>

---

PhishTrace is a Python command-line tool for explainable static analysis of
suspicious `.eml` files. It produces an analyst-ready report with a transparent
rule-based score, IOCs, MITRE ATT&CK mappings, Splunk hunt queries and
experimental Sigma-style rules.

- **Explainable by construction.** Every point comes from a named rule with
  concrete evidence. No ML, no hidden weighting.
- **Safe by default.** Nothing is executed, rendered, opened, fetched or
  extracted. Attachments are hashed in memory; saving them is opt-in.
- **Offline and deterministic.** No network calls unless optional VirusTotal
  hash enrichment is explicitly enabled with an API key.
- **Cross-platform.** Python 3.10+ on Windows, Linux and macOS, using `pathlib`.

## Quick start

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -e ".[dev]"

phishtrace analyze samples/eml/sample_05_phish_credential_lookalike.eml
```

Samples are committed under `samples/eml/`. To regenerate them:

```bash
python samples/generate_samples.py
```

The dataset is synthetic: reserved `.example` domains, RFC 5737 documentation
IPs, inert executables and marker-only PDFs.

## Usage

```text
phishtrace analyze PATH [--format console|json|markdown] [--output DIR]
                        [--splunk] [--sigma] [--enrich vt]
                        [--config PATH] [--save-attachments] [--no-color] [-v]
phishtrace evaluate [--samples DIR] [--labels FILE] [--output DIR]
```

`PATH` may be a single `.eml` file or a directory of `.eml` files. Batch mode
prints a summary table and exits with the highest-severity result.

### Examples

```bash
# Console triage with colour when attached to a terminal
phishtrace analyze suspicious.eml

# Machine-readable JSON on stdout
phishtrace analyze samples/eml --format json > results.json

# Markdown report plus Splunk hunt pack and Sigma rules
phishtrace analyze suspicious.eml --format markdown --output reports/case-42 \
  --splunk --sigma

# Optional VirusTotal hash lookup (requires VT_API_KEY)
export VT_API_KEY="..."   # PowerShell: $env:VT_API_KEY = "..."
phishtrace analyze suspicious.eml --enrich vt

# Opt-in attachment preservation under quarantine/ (never executed)
phishtrace analyze suspicious.eml --output reports/case-42 --save-attachments

# Reproduce the evaluation and write docs/evaluation.md
phishtrace evaluate
```

### Exit codes

| Code | Meaning |
|---:|---|
| 0 | All analysed messages are `legitimate` |
| 1 | Usage/input error |
| 2 | At least one message is `suspicious` or `phishing` |

### Outputs

| Flag | Output |
|---|---|
| `--format console` | Colourised human report (default) |
| `--format json` | Single result or batch array on stdout |
| `--format markdown` | Markdown report file when `--output` is set |
| `--splunk` | `hunt_pack.spl` with escaped, defanged-comment queries |
| `--sigma` | `sigma_NN.yml` experimental detection rules |
| `--save-attachments` | `quarantine/NN_filename.bin` raw bytes, opt-in |
| `evaluate` | `docs/evaluation.md` confusion matrix and misses |

## Scoring

Raw score = positive finding points + mitigating points capped at `-2`, floored
at 0. The displayed score is `min(raw, 10)/10`.

| Verdict | Raw score |
|---|---|
| `legitimate` | 0–2 |
| `suspicious` | 3–5 |
| `phishing` | 6+ |

Rules, thresholds, protected brands, keyword lists and mitigations live in
`config/scoring_rules.yaml`. See [docs/scoring.md](docs/scoring.md) for every
rule.

## Evaluation

The committed sample set contains 18 synthetic messages:

| Class | Samples |
|---|---:|
| legitimate | 4 |
| suspicious | 4 |
| phishing | 10 |

`phishtrace evaluate` classifies all 18 correctly (100% on this fixture set).
That number is a regression check for the synthetic dataset, **not** a claim of
real-world accuracy. Results and per-class metrics are in
[docs/evaluation.md](docs/evaluation.md); the method and caveats are in
[docs/limitations.md](docs/limitations.md).

## Safety and privacy

- Static analysis only; no execution, browser rendering or URL fetching.
- No network access unless `--enrich vt` is requested and `VT_API_KEY` is set.
- VirusTotal lookups send only attachment SHA-256 hashes, cache results under
  `.phishtrace_cache/`, and are rate-limited.
- Archives are listed, never extracted.
- Saved attachments are raw bytes with a `.bin` suffix; handle them as malware.

## Configuration

`config/scoring_rules.yaml` controls rules, points, thresholds, brands,
shorteners, suspicious TLDs, risky/document extensions and keyword lists.
`config/settings.yaml` controls Splunk index/sourcetype, size limits and
enrichment defaults.

`load_config` searches an explicit `--config` path, `PHISHTRACE_CONFIG`,
`./config`, then embedded defaults. Pass a directory or a scoring YAML file.
After tuning, run `phishtrace evaluate` to see the effect on the labelled set.

## Development

```bash
pip install -e ".[dev]"
ruff check .
pytest -q
```

Tests cover MIME parsing, auth/identity analysis, URL and HTML checks,
attachment/PDF/Office/archive scanners, scoring, reports, Splunk/Sigma output,
the CLI, mocked VirusTotal enrichment and end-to-end sample labels. CI runs
lint and tests on Python 3.10 and 3.12.

## Documentation

- [Architecture](docs/architecture.md) – modules, data flow and extension points
- [Scoring reference](docs/scoring.md) – every rule, point value and mitigation
- [Detection coverage](docs/detection_coverage.md) – ATT&CK and hunt pivot map
- [Evaluation results](docs/evaluation.md) – generated confusion matrix
- [Limitations](docs/limitations.md) – what is deliberately out of scope
- [Design decisions](docs/decisions.md) – choices made during the build
- [Example incident report](docs/incident_report.md) – worked synthetic case

## License

MIT. See [LICENSE](LICENSE).