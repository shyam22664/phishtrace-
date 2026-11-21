# Architecture

PhishTrace is a single-process Python package. It reads RFC 822 bytes, derives
static signals, scores each named rule, and renders explainable outputs. No
message is ever delivered, rendered in a browser, opened in a document viewer
or executed.

```mermaid
flowchart LR
    CLI[cli.py] --> Intake[intake/<br/>FileSource / GmailSource stub]
    CLI --> Analyzer[analyzer.py]
    Intake --> Analyzer
    Analyzer --> Parser[parser.py<br/>MIME tree + nested messages]
    Parser --> Headers[headers.py<br/>auth, identities, origin IP]
    Parser --> URLs[urls.py + html_scan.py]
    Parser --> Attachments[attachments.py]
    Attachments --> FileType[filetype.py]
    Attachments --> PDF[pdf_scan.py]
    Attachments --> Office[office_scan.py]
    Attachments --> Archive[archive_scan.py]
    Headers --> Scoring[scoring.py]
    URLs --> Scoring
    Attachments --> Scoring
    Enrichment[enrichment.py<br/>optional VT hash lookup] --> Scoring
    Scoring --> IOC[ioc.py]
    Scoring --> MITRE[mitre.py]
    IOC --> Splunk[splunk.py]
    MITRE --> Sigma[sigma_out.py]
    Scoring --> Report[report.py<br/>console / JSON / Markdown]
    Splunk --> Report
    Sigma --> Report
    CLI --> Evaluate[evaluate.py]
    Evaluate --> Analyzer
```

## Analysis flow

1. `intake.FileSource` expands a file or directory. `gmail_source` documents the
   future Gmail entry point but performs no network or OAuth work.
2. `parser.parse_email` parses bytes with Python's `email` package, walks the
   MIME tree and recursively parses attached `message/rfc822` items. Parsing
   failures are recorded as notes rather than raised.
3. Header analysis extracts authentication results (SPF, DKIM, DMARC),
   alignment, display names, Reply-To/Return-Path/Message-ID domains and the
   first public-looking origin IP from `Received` headers.
4. URL analysis normalises hosts, detects raw-IP, userinfo, punycode, shortener,
   suspicious-TLD and redirect patterns, and compares visible anchor text with
   the href host.
5. Attachments are hashed in memory and dispatched by detected type to the PDF,
   Office and archive scanners. Archives are listed, never extracted. Office
   macro analysis uses `oletools` when available.
6. `scoring.evaluate_signals` turns signals into named findings, applies the
   mitigation cap and returns the raw score plus verdict.
7. `ioc`, `mitre`, `splunk`, `sigma_out` derive pivots and detection content
   from the same result object. `report` renders console, JSON or Markdown.
8. `evaluate.run_evaluation` replays the labelled sample set and writes
   `docs/evaluation.md`; `cli` exposes this as `phishtrace evaluate`.

## Extension points

| Area | Add a rule | Add a data source |
|---|---|---|
| Scoring | Add YAML rule and a `make_finding` call in `scoring.py` | — |
| Intake | — | Implement `EmailSource.fetch()` in `intake/` |
| Attachment scanner | Flag from `AttachmentInfo.flags` or `details` | Add a scanner in `attachments.py` |
| Output | See `report.py` renderers | — |

## Design invariants

- One finding per rule per message, with concrete evidence in `detail`.
- Raw scores are floored at 0; display scores are `min(raw, 10)/10`.
- Mitigating findings are shown, not hidden, and their total is capped at -2.
- Parsing and scanning never execute payloads and never write attachments
  unless `--save-attachments` is explicitly requested.
- Optional VirusTotal lookup is hash-only, disabled unless `VT_API_KEY` is set,
  cached on disk and mocked in tests.

## Modules

| Module | Responsibility |
|---|---|
| `models.py` | `Finding`, `IOC`, `AttachmentInfo`, `AnalysisResult` dataclasses |
| `config.py` | YAML loading, embedded defaults, accessors and limits |
| `domains.py` | Offline registrable-domain logic, punycode and IP helpers |
| `parser.py` | MIME parsing, nested messages, body/HTML/attachment extraction |
| `headers.py` | Header and authentication-result interpretation |
| `urls.py` | URL extraction, normalisation and obfuscation flags |
| `html_scan.py` | HTML parsing for links, forms and JavaScript obfuscation |
| `filetype.py` | Magic-byte sniffing with filename fallback |
| `attachments.py` | Attachment orchestration, hashing and flags |
| `pdf_scan.py` | PDF markers, pypdf annotations and header-clipped parsing |
| `office_scan.py` | OOXML/OLE macro triage through `oletools` |
| `archive_scan.py` | ZIP listing, encryption and bomb guards; no extraction |
| `analyzer.py` | Single entry point and nested-result merging |
| `scoring.py` | Rule evaluation, mitigation cap and verdict thresholds |
| `ioc.py` | IOC de-duplication and defanging |
| `mitre.py` | ATT&CK summary and technique names |
| `splunk.py` | Hunt pack generation with escaped Splunk syntax |
| `sigma_out.py` | Experimental Sigma-style rules for huntable IOCs |
| `report.py` | Console, JSON and Markdown rendering plus recommendations |
| `enrichment.py` | Optional, cached VirusTotal hash lookup |
| `evaluate.py` | Labelled-sample accuracy harness |
| `cli.py` | Argument parsing, batch mode and artifact writing |
