# PhishTrace test emails

11 emails that exercise the "authenticated sender, malicious attachment" problem.
All attachments are HARMLESS: they contain only the indicators a detector should find
(JavaScript action, links to reserved documentation IPs such as 203.0.113.9, look-alike domains,
lure text, a disguised file type, an encrypted zip). No exploit and no real malware.

1. `pip install pikepdf pyzipper` then `python make_test_emails.py` (only needed to regenerate).
2. From your project's virtual environment: `python check_expected.py` (add `--show` for findings).
3. Or one email: `python -m phishtrace analyze eml/00_MASTER_authenticated_malicious_pdf.eml`

Never open these files with a PDF viewer you care about; the point is that PhishTrace reads them
without opening anything. Do not commit real emails next to them.
