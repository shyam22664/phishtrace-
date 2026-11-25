"""Generate PhishTrace test emails. SAFE: every PDF/zip/image is harmless.
The files contain only the *indicators* a detector should catch (JavaScript action, links to reserved
documentation IPs, look-alike domains, lure text, disguised file types). No exploit, no real malware.
Requires: pip install pikepdf pyzipper"""
import base64, io, json
from email.message import EmailMessage
from email.utils import formatdate
from pathlib import Path

import pikepdf
import pyzipper
from pikepdf import Array, Dictionary, Name, ObjectStreamMode, String

OUT = Path(__file__).parent / "eml"
OUT.mkdir(exist_ok=True)
PNG = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==")
BANNER = "PHISHTRACE TEST FILE - HARMLESS"


def make_pdf(text="Invoice 2291. Total due 120.00 EUR.", url=None, js=None, compress=False) -> bytes:
    pdf = pikepdf.new()
    pdf.docinfo["/Title"] = BANNER
    page = pdf.add_blank_page(page_size=(612, 792))
    font = pdf.make_indirect(Dictionary(Type=Name.Font, Subtype=Name.Type1, BaseFont=Name.Helvetica))
    page.Resources = Dictionary(Font=Dictionary(F1=font))
    safe = (text + "  [" + BANNER + "]").replace("(", "[").replace(")", "]")
    page.Contents = pdf.make_stream(f"BT /F1 11 Tf 72 700 Td ({safe}) Tj ET".encode())
    if url:
        link = Dictionary(Type=Name.Annot, Subtype=Name.Link, Rect=Array([72, 650, 300, 690]),
                          A=Dictionary(S=Name.URI, URI=String(url)))
        page.Annots = pdf.make_indirect(Array([pdf.make_indirect(link)]))
    if js:
        pdf.Root.OpenAction = Dictionary(S=Name.JavaScript, JS=String(js))
    buf = io.BytesIO()
    pdf.save(buf, object_stream_mode=ObjectStreamMode.generate if compress else ObjectStreamMode.disable,
             compress_streams=compress)
    return buf.getvalue()


def auth(domain, ok=True):
    if ok:
        return (f"mx.receiver.example; spf=pass smtp.mailfrom={domain}; dkim=pass header.d={domain} "
                f"header.s=sel2026; dmarc=pass (p=REJECT) header.from={domain}")
    return (f"mx.receiver.example; spf=fail smtp.mailfrom={domain}; dkim=none; "
            f"dmarc=fail (p=NONE) header.from={domain}")


def build(name, frm, subject, body, atts, domain, authed=True, extra=None):
    m = EmailMessage()
    m["From"] = frm
    m["To"] = "user@example.net"
    m["Subject"] = subject
    m["Date"] = formatdate(1795000000, usegmt=True)
    m["Message-ID"] = f"<{name}@{domain}>"
    m["Received"] = (f"from mail.{domain} (mail.{domain} [198.51.100.20]) by mx.receiver.example "
                     "with ESMTPS id abc123; Sun, 22 Nov 2026 10:00:01 +0000")
    m["Authentication-Results"] = auth(domain, authed)
    if authed:
        m["DKIM-Signature"] = (f"v=1; a=rsa-sha256; c=relaxed/relaxed; d={domain}; s=sel2026; "
                               "h=from:to:subject:date; bh=ZmFrZS1ib2R5LWhhc2g=; b=ZmFrZS1zaWduYXR1cmU=")
    for k, v in (extra or {}).items():
        m[k] = v
    m.set_content(body)
    for fname, data, mt, st in atts:
        m.add_attachment(data, maintype=mt, subtype=st, filename=fname)
    (OUT / f"{name}.eml").write_bytes(m.as_bytes())


V = "vendor-corp.example"
FROM = "Accounts <accounts@vendor-corp.example>"
INVOICE = "Hi, please find the invoice attached. Thanks."
LURE = "Your invoice is locked. Scan the QR code or log in to verify your account"

# 00 MASTER: authenticated sender, PDF with JavaScript OpenAction + link to raw IP + lure text,
#            everything stored in compressed object streams (hides it from a raw byte search)
build("00_MASTER_authenticated_malicious_pdf", FROM, "Invoice 2291", INVOICE,
      [("invoice_2291.pdf", make_pdf(text=LURE, url="http://203.0.113.9/login",
                                    js="app.alert('PhishTrace test'); app.launchURL('http://203.0.113.9/x');",
                                    compress=True), "application", "pdf")], V)
build("01_authenticated_pdf_javascript_only", FROM, "Invoice 2291", INVOICE,
      [("invoice.pdf", make_pdf(js="app.alert('PhishTrace test');", compress=True), "application", "pdf")], V)
build("02_authenticated_pdf_link_raw_ip_plain", FROM, "Invoice 2291", INVOICE,
      [("invoice.pdf", make_pdf(url="http://203.0.113.9/login"), "application", "pdf")], V)
build("03_authenticated_pdf_link_raw_ip_compressed", FROM, "Invoice 2291", INVOICE,
      [("invoice.pdf", make_pdf(url="http://203.0.113.9/login", compress=True), "application", "pdf")], V)
build("04_authenticated_pdf_link_lookalike_domain", FROM, "Invoice 2291", INVOICE,
      [("invoice.pdf", make_pdf(url="http://examp1ebank-login.example/pay", compress=True), "application", "pdf")], V)
build("05_authenticated_pdf_text_lure_no_link", FROM, "Invoice 2291", INVOICE,
      [("invoice.pdf", make_pdf(text=LURE), "application", "pdf")], V)
build("06_CONTROL_clean_invoice_own_domain_link", FROM, "Invoice 2291", INVOICE,
      [("invoice.pdf", make_pdf(url="https://pay.vendor-corp.example/invoice/2291"), "application", "pdf")], V)
build("07_unauthenticated_full_phish", "ExampleBank Security <alerts@examp1ebank-support.example>",
      "URGENT: verify your account immediately", "Action required within 24 hours. Open the attached notice.",
      [("notice.pdf", make_pdf(text=LURE, url="http://203.0.113.9/login",
                               js="app.alert('PhishTrace test');", compress=True), "application", "pdf")],
      "examp1ebank-support.example", authed=False, extra={"Reply-To": "refunds@freemail.example"})
build("08_authenticated_photo_is_really_an_exe", FROM, "Site photos", "Photos from the site visit attached.",
      [("site_photo.jpg", b"MZ" + b"\x00" * 128 + b"PHISHTRACE-TEST-DUMMY", "image", "jpeg")], V)
zb = io.BytesIO()
with pyzipper.AESZipFile(zb, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as z:
    z.setpassword(b"1234")
    z.writestr("run_me.js", "// PhishTrace harmless test file")
build("09_authenticated_encrypted_zip_with_password_in_body", FROM, "Documents",
      "Documents attached. The password is: 1234", [("documents.zip", zb.getvalue(), "application", "zip")], V)
build("10_CONTROL_clean_photo", FROM, "Logo", "Our new logo is attached.", [("logo.png", PNG, "image", "png")], V)

expected = {
 "00_MASTER_authenticated_malicious_pdf.eml": {"verdict_in": ["phishing"], "rules_all": ["ATT_PDF_ACTIVE", "URL_IP_HOST"]},
 "01_authenticated_pdf_javascript_only.eml": {"verdict_in": ["suspicious", "phishing"], "rules_all": ["ATT_PDF_ACTIVE"]},
 "02_authenticated_pdf_link_raw_ip_plain.eml": {"verdict_in": ["suspicious", "phishing"], "rules_all": ["URL_IP_HOST"]},
 "03_authenticated_pdf_link_raw_ip_compressed.eml": {"verdict_in": ["suspicious", "phishing"], "rules_all": ["URL_IP_HOST"]},
 "04_authenticated_pdf_link_lookalike_domain.eml": {"verdict_in": ["suspicious", "phishing"], "rules_all": ["URL_LOOKALIKE_DOMAIN"]},
 "05_authenticated_pdf_text_lure_no_link.eml": {"verdict_in": ["suspicious", "phishing"], "rules_all": ["ATT_PDF_TEXT_CREDENTIAL"]},
 "06_CONTROL_clean_invoice_own_domain_link.eml": {"verdict_in": ["legitimate"], "rules_none": ["URL_IP_HOST", "URL_LOOKALIKE_DOMAIN", "ATT_PDF_ACTIVE"]},
 "07_unauthenticated_full_phish.eml": {"verdict_in": ["phishing"], "rules_all": ["AUTH_SPF_FAIL", "ID_LOOKALIKE_DOMAIN"]},
 "08_authenticated_photo_is_really_an_exe.eml": {"verdict_in": ["suspicious", "phishing"], "rules_all": ["ATT_TYPE_MISMATCH"]},
 "09_authenticated_encrypted_zip_with_password_in_body.eml": {"verdict_in": ["suspicious", "phishing"], "rules_all": ["ATT_ENCRYPTED_ARCHIVE"]},
 "10_CONTROL_clean_photo.eml": {"verdict_in": ["legitimate"]},
}
(Path(__file__).parent / "expected.json").write_text(json.dumps(expected, indent=2))
print(f"wrote {len(list(OUT.glob('*.eml')))} emails and expected.json")
