# Incident report: `sample_05_phish_credential_lookalike.eml`

> Synthetic training case. All domains are reserved `.example` names and all
> IPs are RFC 5737 documentation addresses. No real user, brand or
> infrastructure is involved.

## Case metadata

| Field | Value |
|---|---|
| Case ID | PT-2024-005 (training) |
| Source file | `samples/eml/sample_05_phish_credential_lookalike.eml` |
| Analysis mode | Static, offline (VirusTotal enrichment not enabled) |
| PhishTrace verdict | `phishing` |
| Score | 10/10 displayed (raw 11) |
| Analyst | SOC tier 1 (training) |
| Status | Contained in exercise |

## Executive summary

A message impersonating "Examplebank" arrived from
`alerts@examp1ebank-support.example`, a look-alike of the protected brand domain
`examplebank.com`. SPF and DMARC failed, the displayed link text claimed
`examplebank.com` while the href pointed to
`examp1ebank-login.example/login`, and the body used a 24-hour urgency prompt.
PhishTrace scored the message 11 raw points (`phishing`). The message should be
removed from mailboxes, the look-alike domain and origin IP blocked, and mail
telemetry hunted for users who received or clicked it.

## Observed facts

| Field | Observed value |
|---|---|
| From | `alerts@examp1ebank-support.example` |
| Display name | `Account Security` |
| Reply-To | none |
| Return-Path | `bounce@examp1ebank-support.example` |
| Subject | `Account verification required` |
| Message date | Fri, 05 Jan 2024 09:40:00 +0000 |
| Likely origin IP | `198.51.100.23` |
| SPF | `fail` (`smtp.mailfrom=alerts@examp1ebank-support.example`) |
| DKIM | `none` |
| DMARC | `fail` (`header.from=examp1ebank-support.example`) |

## Evidence and scoring

| Points | Rule | Evidence |
|---:|---|---|
| +2 | `AUTH_SPF_FAIL` | SPF failed for the sending domain |
| +2 | `AUTH_DMARC_FAIL` | DMARC failed for the From domain |
| +3 | `ID_LOOKALIKE_DOMAIN` | sender domain resembles brand `examplebank` by character substitution |
| +3 | `URL_TEXT_MISMATCH` | anchor text `examplebank.com` points to `examp1ebank-login.example` |
| +0 | `URL_DOMAIN_DIFFERS_SENDER` | at least one link uses a domain different from the sender (informational) |
| +1 | `BODY_URGENCY` | phrase `within 24 hours` |

The informational zero-point rule is retained because it explains the pivot even
though it does not change the verdict.

## Indicators of compromise

| Type | Defanged value | Source | Handling |
|---|---|---|---|
| domain | `examp1ebank-support[.]example` | header:From | block / monitor |
| domain | `examp1ebank-login[.]example` | body link href | block |
| ip | `198[.]51[.]100[.]23` | header:Received | block / hunt |
| url | `hxxp://examp1ebank-login[.]example/login` | body | block |
| email | `alerts[at]examp1ebank-support[.]example` | header:From | block sender |
| email | `bounce[at]examp1ebank-support[.]example` | header:Return-Path | monitor |
| url | `hxxps://examplebank[.]com/login` | body anchor text | do not block solely on this value |

`examplebank.com` appears in the IOC table because the visible link text was
recovered from the HTML. It is the legitimate brand domain, not the href
destination. Blocking it would create a self-inflicted outage.

## MITRE ATT&CK

| Technique | Relevance |
|---|---|
| T1566.002 Spearphishing Link | Primary delivery vector: credential-harvesting link |
| T1204.001 User Execution: Malicious Link | Recipient must click the link for the lure to work |
| T1036 Masquerading | Display-name and brand impersonation |
| T1027 Obfuscated Files or Information | Look-alike domain and link-text deception |
| T1598.003 Phishing for Information | Credential collection objective |

## Response actions

1. **Contain mail.** Purge the message from recipient inboxes using the
   subject/Message-ID pair; do not rely on the display name alone.
2. **Block infrastructure.** Block `examp1ebank-login.example` at DNS/web proxy
   and `198.51.100.23` at the egress firewall. Monitor, but do not block,
   `examplebank.com`.
3. **Hunt.** Use the generated Splunk pack to query DNS (Sysmon 22), network
   connections (Sysmon 3) and proxy logs for both domains and the origin IP.
   Search for `alerts@examp1ebank-support.example` and the subject in mail logs.
4. **Contain identity risk.** For any user who clicked, reset credentials,
   revoke active sessions and check MFA/conditional-access logs.
5. **Tune detections.** If the look-alike domain evades a local brand list, add
   `examplebank` and the observed `examp1ebank-*` pattern to protected brands
   and re-run `phishtrace evaluate`.
6. **Document.** Attach this report, the raw email hash, the hunt pack and the
   Sigma rule(s) to the case record.

## Hunt queries

The full pack is reproducible with:

```bash
phishtrace analyze samples/eml/sample_05_phish_credential_lookalike.eml \
  --format markdown --output reports/pt-2024-005 --splunk --sigma
```

Representative searches:

```spl
index=sysmon EventCode=22 (QueryName="examp1ebank-login.example" OR QueryName="*.examp1ebank-login.example")
| stats count min(_time) as first_seen max(_time) as last_seen by host, Image, QueryName
| convert ctime(first_seen) ctime(last_seen)

index=sysmon EventCode=3 DestinationIp="198.51.100.23"
| stats count min(_time) as first_seen max(_time) as last_seen by host, Image, DestinationIp, DestinationPort
| convert ctime(first_seen) ctime(last_seen)
```

## Analyst judgement and gaps

- The verdict is driven by multiple independent signals, not one keyword. Even
  without the body urgency phrase the message remains `phishing`.
- PhishTrace did not visit the URL, open the page or detonate anything. The
  credential-harvesting claim is inferred from the URL path, look-alike domain,
  link-text deception and urgency language; it is not confirmed by rendering.
- The origin IP is derived from the topmost usable `Received` header and could
  be forged. Treat it as a lead, not attribution.
- Domain age, live DNS and certificate reputation were not checked.
- VirusTotal enrichment was disabled because no API key was configured in this
  training run.

## Closure checklist

- [x] Message analysed statically and scored with evidence
- [x] IOCs defanged and classified by pivot type
- [x] ATT&CK techniques mapped
- [x] Splunk hunt pack and Sigma rules generated
- [x] Legitimate brand domain separated from malicious href
- [x] Limitations stated for the case record
