# PhishTrace scoring reference

Every point in a PhishTrace score is produced by a named rule. There is no
machine learning and no hidden weighting: remove a rule from
`config/scoring_rules.yaml` and its points disappear from every report.

Score = sum of positive finding points, plus mitigating points capped at
`-2`. The raw total is floored at 0. Reports show `min(raw, 10)/10` and the raw
value beside it.

| Verdict | Raw score |
|---|---|
| `legitimate` | 0–2 |
| `suspicious` | 3–5 |
| `phishing` | 6 or more |

## Authentication

| Rule ID | Trigger | Points | ATT&CK |
|---|---|---:|---|
| `AUTH_SPF_FAIL` | SPF result `fail` | +2 | T1566.002 |
| `AUTH_SPF_SOFTFAIL` | SPF result `softfail` | +1 | T1566.002 |
| `AUTH_DKIM_FAIL` | DKIM result `fail` | +2 | T1566.002 |
| `AUTH_DMARC_FAIL` | DMARC result `fail` | +2 | T1566.002 |
| `AUTH_MISSING` | No SPF, DKIM or DMARC results at all | +1 | T1566.002 |

## Sender identity

| Rule ID | Trigger | Points | ATT&CK |
|---|---|---:|---|
| `ID_REPLYTO_MISMATCH` | Reply-To registered domain differs from From | +2 | T1566.002 |
| `ID_RETURNPATH_MISMATCH` | Return-Path registered domain differs from From | +1 | T1566.002 |
| `ID_DISPLAY_NAME_SPOOF` | Protected brand in display name, sender domain is not that brand | +2 | T1036 |
| `ID_LOOKALIKE_DOMAIN` | Look-alike domain (edit distance, substitutions, keyword or punycode) | +3 | T1566.002, T1027 |
| `ID_MSGID_MISMATCH` | Message-ID domain differs from the From registered domain | +1 | T1566.002 |

## URLs

| Rule ID | Trigger | Points | ATT&CK |
|---|---|---:|---|
| `URL_TEXT_MISMATCH` | Anchor text shows one domain, href goes to another | +3 | T1566.002, T1204.001 |
| `URL_IP_HOST` | URL host is a raw IP (dotted, decimal, octal or hex) | +3 | T1566.002 |
| `URL_USERINFO_TRICK` | URL authority contains `@` userinfo | +3 | T1566.002, T1027 |
| `URL_PUNYCODE` | Punycode or mixed-script host | +2 | T1027 |
| `URL_SHORTENER` | Known URL shortener | +1 | T1566.002 |
| `URL_SUSPICIOUS_TLD` | TLD on the suspicious list | +1 | T1566.002 |
| `URL_REDIRECT_PARAM` | Encoded redirect parameter containing a URL | +1 | T1027 |
| `URL_DOMAIN_DIFFERS_SENDER` | A link domain differs from the sender | 0 (info) | T1566.002 |

## Body content

| Rule ID | Trigger | Points | ATT&CK |
|---|---|---:|---|
| `BODY_URGENCY` | Urgency language (maximum once) | +1 | T1566 |
| `BODY_CREDENTIAL_REQUEST` | Asks to verify/login/confirm credentials | +1 | T1598.003 |
| `BODY_PASSWORD_FOR_ATTACHMENT` | Password in body plus an encrypted attachment | +2 | T1566.001 |

## Attachments

| Rule ID | Trigger | Points | ATT&CK |
|---|---|---:|---|
| `ATT_DOUBLE_EXT` | Document extension followed by executable/script extension | +3 | T1036.007 |
| `ATT_TYPE_MISMATCH` | Detected type differs from the extension | +3 | T1036 |
| `ATT_RISKY_TYPE` | Executable, script or other risky type | +2 | T1204.002 |
| `ATT_ENCRYPTED_ARCHIVE` | Encrypted archive | +2 | T1027 |
| `ATT_PDF_ACTIVE` | PDF contains `/JavaScript`, `/JS`, `/Launch` or `/OpenAction` | +3 | T1204.002 |
| `ATT_PDF_URI` | PDF contains external link annotations | +1 | T1566.002 |
| `ATT_MACRO_AUTOEXEC` | VBA macro with an auto-exec trigger | +3 | T1059.005 |
| `ATT_MACRO_PRESENT` | VBA macro without an auto-exec trigger | +2 | T1059.005 |
| `ATT_HTML_CRED_FORM` | HTML body or attachment contains a password form | +3 | T1598.003 |
| `ATT_HTML_OBFUSCATED_JS` | HTML body or attachment uses obfuscated JavaScript | +2 | T1027 |
| `ENRICH_KNOWN_MALICIOUS` | Optional VirusTotal lookup flagged an attachment hash | +5 | T1204.002 |

## Mitigating factors

Mitigations are shown as their own findings so an analyst can see why the score
dropped. Their total is capped at `-2` no matter how many fire.

| Rule ID | Trigger | Points | ATT&CK |
|---|---|---:|---|
| `MIT_DMARC_ALIGNED_PASS` | DMARC passed and the domain is relaxed-aligned with From | -1 | — |
| `MIT_LIST_UNSUBSCRIBE` | `List-Unsubscribe` present on a DMARC-passing message | -1 | — |
| `MIT_ALL_LINKS_SENDER_DOMAIN` | Every extracted link uses the sender's registered domain | -1 | — |

## Thresholds and tuning

`config/scoring_rules.yaml` stores thresholds, the display cap, the mitigation
cap and every rule. Change a number and re-run `phishtrace evaluate` to see the
effect on the sample set. The sample labels are never edited to hide a
misclassification; see `docs/evaluation.md`.

## ATT&CK references

- T1566.001 Spearphishing Attachment
- T1566.002 Spearphishing Link
- T1036 Masquerading
- T1036.007 Double File Extension
- T1204.001 Malicious Link
- T1204.002 Malicious File
- T1027 Obfuscated Files or Information
- T1059.005 Visual Basic
- T1598.003 Spearphishing Link (credential harvesting)
