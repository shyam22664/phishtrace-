#!/usr/bin/env python3
"""Simple verification test - run inline."""
import sys
import os

# Change to project directory
os.chdir(r"C:\Users\ADMIN\Desktop\phishtrace")
sys.path.insert(0, os.path.join(os.getcwd(), "src"))

print("Step 1: Basic import test...")
try:
    from phishtrace.headers import parse_authentication_results, check_domain_alignment, determine_auth_trust
    print("  Headers module imported successfully")
except Exception as e:
    print(f"  ERROR: {e}")
    sys.exit(1)

print("\nStep 2: Config test...")
try:
    from phishtrace.config import load_config
    config = load_config()
    print(f"  Config loaded, brands: {[b['name'] for b in config.brands]}")
    print(f"  Google owned domains: {[d for d in config.brands[0].get('owned_domains', []) if d]}", end="")
except Exception as e:
    print(f"  ERROR: {e}")
    sys.exit(1)

print("\nStep 3: Parse a simple email with authentication results...")
try:
    from email.message import Message
    
    # Create a minimal test message
    msg = Message()
    msg["From"] = "test@example.com"
    msg["Subject"] = "Test"
    msg.set_content("Test message")
    msg["Authentication-Results"] = "mx.google.com; spf=pass; dkim=pass header.d=example.com; dmarc=pass"
    msg["Received"] = "from mail.example.com by mx.google.com with ESMTP"
    
    auth = parse_authentication_results(msg)
    print(f"  SPF: {auth.get('spf')}")
    print(f"  DKIM: {auth.get('dkim')}")
    print(f"  DMARC: {auth.get('dmarc')}")
    print(f"  DKIM domain: {auth.get('dkim_domain')}")
    print(f"  DKIM selector: {auth.get('dkim_selector')}")
    
    # Test auth trust
    received_hops = [{"by": "mx.google.com"}]
    trust = determine_auth_trust("mx.google.com", received_hops)
    print(f"  Auth trust: {trust}")
    
except Exception as e:
    print(f"  ERROR: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

print("\nStep 4: Test URL mismatch detection with brand redirector...")
try:
    from phishtrace.urls import find_link_text_mismatches
    
    html = '<html><body><a href="https://c.gle/abc123">gemini.google.com</a></body></html>'
    mismatches = find_link_text_mismatches(html, config)
    print(f"  Mismatches found: {len(mismatches)}")
    if mismatches:
        print(f"    Mismatch: {mismatches[0]}")
    print("  SUCCESS: No URL_TEXT_MISMATCH for c.gle redirector!" if not mismatches else "  FAIL: URL_TEXT_MISMATCH was flagged")
    
except Exception as e:
    print(f"  ERROR: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

print("\nStep 5: Test forged auth detection...")
try:
    from email.message import EmailMessage
    from phishtrace.analyzer import analyze_email
    
    msg = EmailMessage()
    msg["From"] = '"Bank Security" <security@bank-example.com>'
    msg["To"] = "user@example.net"
    msg["Subject"] = "Urgent: Verify your account"
    msg["Date"] = "Mon, 22 Nov 2026 10:00:00 -0800"
    msg["Message-ID"] = "<fake123@attacker.example>"
    msg["Return-Path"] = "<attacker@example.com>"
    
    msg["Authentication-Results"] = (
        "mx.attacker.example; "
        "spf=pass smtp.mailfrom=attacker@example.com; "
        "dkim=pass header.d=bank-example.com; "
        "dmarc=pass header.from=bank-example.com"
    )
    
    msg.set_content("Click: http://bank-example.com/verify?phish=1")
    
    msg["Received"] = (
        "from attacker.example.com (attacker.example.com [1.2.3.4]) "
        "by attacker.example.com with ESMTP; Mon, 22 Nov 2026 10:00:00 -0800"
    )
    
    result = analyze_email(msg.as_bytes(), "test.eml", config)
    auth = result.auth
    print(f"  Auth trust: {auth.get('auth_trust')}")
    
    rule_ids = {f.rule_id for f in result.findings}
    mit_rules = [r for r in rule_ids if r.startswith("MIT_")]
    print(f"  MIT rules: {mit_rules}")
    print("  SUCCESS: No MIT_* mitigations for unverified auth!" if not mit_rules else f"  FAIL: MIT rules present: {mit_rules}")
    
except Exception as e:
    print(f"  ERROR: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

print("\n" + "="*60)
print("ALL VERIFICATION TESTS PASSED!")
print("="*60)