# Limitations

PhishTrace is an explainable static triage aid. It complements, and does not
replace, email gateway controls, sandboxing, endpoint telemetry and analyst
judgement.

## Analysis boundaries

- **Nothing is executed.** URLs are not fetched, HTML is not rendered, documents
  are not opened and archives are never extracted. Behavioural payloads that
  only appear at runtime are invisible.
- **Header auth results are taken at face value.** PhishTrace reads the
  `Authentication-Results` and `Received` headers present in the file. It does
  not perform its own SPF, DKIM or DMARC validation, and it cannot tell whether
  an upstream filter removed or rewrote headers.
- **Forged headers are possible.** Origin-IP and received-timeline views are
  heuristic; the topmost `Received` header is attacker-controlled in a raw
  message.
- **Attachment scanning is signature- and marker-based.** PDF active-content
  checks look for `/JavaScript`, `/JS`, `/Launch`, `/OpenAction` and external
  URIs. Obfuscated or malformed PDFs, and documents that exploit a viewer
  without these markers, may be missed.
- **Office macro coverage depends on `oletools`.** Test fixtures that exercise
  the macro path are synthetic and the macro scanner is an indicator, not a
  full VBA semantic analyser.
- **Encrypted archives are not decrypted.** PhishTrace notes the encryption and
  a password found in the body, but does not inspect contents.
- **Archives are listed only.** RAR and 7z contents are not inspected without
  additional dependencies, and archive members are never written to disk.
- **Image-only phishing, QR codes and attachments shown as images** are out of
  scope. There is no OCR or vision analysis.
- **Domain age, reputation and live DNS are not checked.** A newly registered
  or already-sinkholed domain looks the same offline.
- **VirusTotal enrichment is optional and hash-only.** It requires `VT_API_KEY`,
  is rate-limited, cached on disk, and reports "unknown" for hashes VT has not
  seen. Absence of a VT hit is not evidence of safety.
- **No eml forensic preservation.** PhishTrace reads bytes for analysis; it is
  not a chain-of-custody or evidence-packaging tool.

## Detection gaps

- Look-alike detection uses edit distance, character substitution, brand
  keywords and punycode over configured brands. Brands not listed in
  `config/scoring_rules.yaml` are not protected.
- Link-text mismatch comparison uses the first anchor/href pair found; pages
  with many links are summarised rather than exhaustively explained.
- Body keyword lists are intentionally small and English-centric. They can be
  evaded by paraphrasing, other languages or image text.
- URL shorteners and suspicious TLDs are static allow/deny lists, not
  reputation feeds.
- The `.example`, `.test` and `.invalid` TLDs used by the synthetic dataset are
  not in the public suffix snapshot, so registrable-domain extraction falls
  back to the last two labels for those names.

## Evaluation caveats

- The sample set contains 18 synthetic messages (4 legitimate, 4 suspicious,
  10 phishing). The reported 100% accuracy is a regression check for these
  fixtures, not a claim of real-world accuracy.
- Labels were fixed before scoring. A miss is fixed by improving a rule or
  documented; labels are never edited to hide an error.
- The dataset avoids real malicious content and only uses reserved `.example`
  domains and RFC 5737 documentation IPs, so it cannot measure coverage of
  live campaigns.

## Operational caveats

- Attachment saving (`--save-attachments`) writes raw bytes with a `.bin`
  suffix under `quarantine/`; it is opt-in and should be used with normal
  malware-handling controls.
- Batch mode processes files sequentially; very large mailboxes require
  external orchestration.
- `gmail_source.py` is a documented stub and intentionally performs no OAuth or
  mailbox access.
