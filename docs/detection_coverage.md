# Detection coverage

This page maps every emitted rule to the evidence it uses and the ATT&CK
technique(s) it supports. Point values and triggers are defined in
`config/scoring_rules.yaml`; the scoring semantics are in `docs/scoring.md`.

## Coverage matrix

| Rule | Evidence source | ATT&CK | Output |
|---|---|---|---|
| `AUTH_SPF_FAIL` | `Authentication-Results` | T1566.002 | Finding + mail-auth context |
| `AUTH_SPF_SOFTFAIL` | `Authentication-Results` | T1566.002 | Finding |
| `AUTH_DKIM_FAIL` | `Authentication-Results` | T1566.002 | Finding |
| `AUTH_DMARC_FAIL` | `Authentication-Results` | T1566.002 | Finding |
| `AUTH_MISSING` | absence of auth results | T1566.002 | Finding |
| `ID_REPLYTO_MISMATCH` | From and Reply-To domains | T1566.002 | Finding + IOC |
| `ID_RETURNPATH_MISMATCH` | From and Return-Path domains | T1566.002 | Finding + IOC |
| `ID_DISPLAY_NAME_SPOOF` | display name and From domain | T1036 | Finding |
| `ID_LOOKALIKE_DOMAIN` | From domain vs configured brands | T1566.002, T1027 | Finding + IOC |
| `ID_MSGID_MISMATCH` | Message-ID and From domains | T1566.002 | Finding |
| `URL_TEXT_MISMATCH` | HTML anchor text vs href host | T1566.002, T1204.001 | Finding + URL IOC |
| `URL_IP_HOST` | URL host | T1566.002 | Finding + URL/IP IOC |
| `URL_USERINFO_TRICK` | URL authority | T1566.002, T1027 | Finding + URL IOC |
| `URL_PUNYCODE` | URL host | T1027 | Finding + URL IOC |
| `URL_SHORTENER` | URL host allow/deny list | T1566.002 | Finding + URL IOC |
| `URL_SUSPICIOUS_TLD` | URL suffix list | T1566.002 | Finding + URL IOC |
| `URL_REDIRECT_PARAM` | URL query string | T1027 | Finding + URL IOC |
| `URL_DOMAIN_DIFFERS_SENDER` | link domains vs From domain | T1566.002 | Informational finding |
| `BODY_URGENCY` | text/plain + text/html body | T1566 | Finding |
| `BODY_CREDENTIAL_REQUEST` | text/plain + text/html body | T1598.003 | Finding |
| `BODY_PASSWORD_FOR_ATTACHMENT` | body + encrypted archive | T1566.001 | Finding |
| `ATT_DOUBLE_EXT` | attachment filename | T1036.007 | Finding + filename IOC |
| `ATT_TYPE_MISMATCH` | magic bytes vs extension | T1036 | Finding + hash IOC |
| `ATT_RISKY_TYPE` | extension / detected type | T1204.002 | Finding + hash IOC |
| `ATT_ENCRYPTED_ARCHIVE` | ZIP flags | T1027 | Finding + hash IOC |
| `ATT_PDF_ACTIVE` | PDF markers | T1204.002 | Finding + hash IOC |
| `ATT_PDF_URI` | PDF link annotations | T1566.002 | Finding + hash/URL IOC |
| `ATT_MACRO_AUTOEXEC` | VBA entry points | T1059.005 | Finding + hash IOC |
| `ATT_MACRO_PRESENT` | VBA project presence | T1059.005 | Finding + hash IOC |
| `ATT_HTML_CRED_FORM` | HTML password input | T1598.003 | Finding + hash IOC |
| `ATT_HTML_OBFUSCATED_JS` | JavaScript obfuscation patterns | T1027 | Finding + hash IOC |
| `ENRICH_KNOWN_MALICIOUS` | optional VirusTotal hash lookup | T1204.002 | Finding + hash IOC |

## ATT&CK coverage

| Technique | Emitting rules |
|---|---|
| T1566 Phishing | `BODY_URGENCY` |
| T1566.001 Spearphishing Attachment | `BODY_PASSWORD_FOR_ATTACHMENT` |
| T1566.002 Spearphishing Link | auth, identity, URL rules, `ATT_PDF_URI` |
| T1036 Masquerading | `ID_DISPLAY_NAME_SPOOF`, `ATT_TYPE_MISMATCH` |
| T1036.007 Double File Extension | `ATT_DOUBLE_EXT` |
| T1204.001 User Execution: Malicious Link | `URL_TEXT_MISMATCH` |
| T1204.002 User Execution: Malicious File | `ATT_RISKY_TYPE`, `ATT_PDF_ACTIVE`, `ENRICH_KNOWN_MALICIOUS` |
| T1027 Obfuscated Files or Information | `ID_LOOKALIKE_DOMAIN`, `URL_USERINFO_TRICK`, `URL_PUNYCODE`, `URL_REDIRECT_PARAM`, `ATT_ENCRYPTED_ARCHIVE`, `ATT_HTML_OBFUSCATED_JS` |
| T1059.005 Visual Basic | `ATT_MACRO_AUTOEXEC`, `ATT_MACRO_PRESENT` |
| T1598.003 Phishing for Information | `BODY_CREDENTIAL_REQUEST`, `ATT_HTML_CRED_FORM` |

## Hunt pivots

Findings feed three pivot types:

| Pivot | Source | Splunk query shape | Sigma output |
|---|---|---|---|
| Domain | URL hosts, sender domains, extracted domains | Sysmon EventID 22 DNS query | `sigma_*.yml` |
| IP | URL hosts, `Received` origin IP | Sysmon EventID 3 network connection | `sigma_*.yml` |
| Hash | attachment SHA-256 | Sysmon EventID 1 process creation | `sigma_*.yml` |
| Filename | attachment names | Sysmon EventID 11 file creation | `sigma_*.yml` |

Private and reserved IPs are excluded from hunt queries. Attack URLs are
defanged in comments, while the machine-readable query values remain exact.

## Deliberate non-coverage

- Live DNS, WHOIS, TLS certificate and domain-age lookups.
- Sandbox detonation and behavioural analysis.
- Attachment decryption and archive extraction.
- Image OCR, QR decoding and rendering-based link discovery.
- Mailbox-wide search, automated blocking and remediation actions.
- Gmail or Microsoft 365 mailbox ingestion (source stub only).

These are documented in `docs/limitations.md` so the boundary of the tool is
explicit during an investigation.
