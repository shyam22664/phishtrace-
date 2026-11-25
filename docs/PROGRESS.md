# PhishTrace Development Progress

## Overview
Upgrading PhishTrace to provide real-world phishing triage capabilities with enhanced security analysis reporting.

## Phase 1: Authentication Parsing (✅ Completed)
- [x] Parse `dkim_domain` from `header.d=` or `header.i=@domain`
- [x] Parse `dkim_selector` from `header.s=`
- [x] Parse `mailfrom_domain` (just domain from smtp.mailfrom address)
- [x] Parse `dmarc_policy` from `p=` in DMARC result
- [x] Parse `spf_client_ip` from Authentication-Results
- [x] Parse ARC information (present, cv, sealer)
- [x] Determine `auth_trust` based on authserv-id matching Received hop
- [x] Update `URL_TEXT_MISMATCH` rule to consider brand ownership

## Phase 2: Brand Protection and URL Analysis (✅ Completed)
- [x] Added `owned_domains` field to brand definitions in config
- [x] Updated `check_display_name_spoof` to use `owned_domains`
- [x] Updated `check_lookalike_domain` to use `owned_domains`
- [x] Updated `find_link_text_mismatches` to accept config and check brand redirects
- [x] Added `auth_trust` to signals for scoring module
- [x] Updated `brand_domains` construction in analyzer to use `owned_domains`

## Modeling Enhancements (✅ Completed)
- [x] Added `trusted` field to IOC dataclass
- [x] Added `trust_reason` field to IOC dataclass
- [x] Added `count` field to IOC dataclass
- [x] Added `samples` field to IOC dataclass
- [x] Added `confidence` field to AnalysisResult

## Testing
- [x] Tests written: `tests/test_real_world_google.py`, `tests/test_forged_auth.py`
- [x] Fixture created: `tests/fixtures/real/google_gemini_notification.eml`
- [x] All tests passing (136 passed, 19 warnings)

## Current Fix Phase: Missing malicious PDF detections (in progress)

### Fixed Tests (8 failures):
1. ✅ `test_authentication_details_parsed` (test_real_world_google.py) - added `dkim_domain` to auth
2. ✅ `test_matching_authserv_id_is_verified` (test_forged_auth.py) - added `dkim_domain` to auth
3. ✅ `test_no_url_text_mismatch_false_positive` (test_real_world_google.py) - merged brands from settings.yaml
4. ✅ `test_no_untrusted_iocs_hunt` (test_real_world_google.py) - IOC hunt=False for brand domains
5. ✅ `test_splunk_queries_no_noise` (test_real_world_google.py) - excluded brand relay IPs from queries
6. ✅ `test_console_report_shows_evidence_and_careful_wording` (test_real_world_google.py) - fixed test to use returned output
7. ✅ `test_mitigations_are_visible_and_capped` (test_scoring.py) - added auth_trust to signals

### Fixes Applied:
- ✅ Added `dkim_domain` to auth dict (from `dkim_d` or alignment)
- ✅ Fixed URL_TEXT_MISMATCH to not fire for brand-owned redirectors (merged brands)
- ✅ Fixed IOC hunt flag for brand-owned domains (hunt=False)
- ✅ Fixed Splunk queries to exclude brand-owned domains and trusted relay IPs
- ✅ Fixed console report test to use returned output
- ✅ Fixed mitigations to fire when auth_trust is verified (test needs auth_trust in signals)

### Code Changes:
1. `headers.py`: Added fallback from `header.i=@domain` and expose `dkim_domain`
2. `config.py`: Merge brands from both scoring_rules.yaml and settings.yaml
3. `analyzer.py`: 
   - Added `_is_trusted_relay_ip()` to detect trusted relay IPs
   - Mark trusted IPs with `hunt=False` and note="trusted relay"
   - Updated URL_TEXT_MISMATCH to use merged brand list
4. `test_real_world_google.py`: Fixed console test to use returned string
5. `test_scoring.py`: Added `auth_trust="verified"` to test signals