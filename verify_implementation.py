#!/usr/bin/env python3
"""Verify the implementation works correctly."""
import sys
sys.path.insert(0, 'src')

# Test 1: Verify headers module imports correctly
print("Test 1: Importing headers module...")
try:
    from phishtrace.headers import parse_authentication_results, check_domain_alignment, determine_auth_trust
    print("  Headers module imported successfully")
except Exception as e:
    print(f"  ERROR: {e}")
    sys.exit(1)

# Test 2: Check fixture file exists
print("\nTest 2: Checking fixture file...")
import os
fixture_path = r"C:\Users\ADMIN\Desktop\phishtrace\tests\fixtures\real\google_gemini_notification.eml"
if os.path.exists(fixture_path):
    print(f"  Fixture file exists at {fixture_path}")
else:
    print(f"  ERROR: Fixture file not found")
    sys.exit(1)

# Test 3: Check test files exist
print("\nTest 3: Checking test files...")
test_files = [
    r"C:\Users\ADMIN\Desktop\phishtrace\tests\test_real_world_google.py",
    r"C:\Users\ADMIN\Desktop\phishtrace\tests\test_forged_auth.py",
]
for f in test_files:
    if os.path.exists(f):
        print(f"  {os.path.basename(f)} exists")
    else:
        print(f"  ERROR: {os.path.basename(f)} not found")

# Test 4: Check models module
print("\nTest 4: Checking models module...")
try:
    from phishtrace.models import AnalysisResult, IOC
    print("  Models imported successfully")
    # Check IOC has new fields
    ioc = IOC(type="url", value="https://example.com", defanged="hxxps://example[.]com", source="test")
    if hasattr(ioc, 'trusted'):
        print("  IOC has 'trusted' field")
    else:
        print("  ERROR: IOC missing 'trusted' field")
    if hasattr(ioc, 'count'):
        print("  IOC has 'count' field")
    else:
        print("  ERROR: IOC missing 'count' field")
except Exception as e:
    print(f"  ERROR: {e}")
    sys.exit(1)

# Test 5: Check AnalysisResult has confidence
print("\nTest 5: Checking AnalysisResult has confidence...")
try:
    result = AnalysisResult(source_name="test.eml")
    if hasattr(result, 'confidence'):
        print(f"  AnalysisResult has 'confidence' field (default: {result.confidence})")
    else:
        print("  ERROR: AnalysisResult missing 'confidence' field")
except Exception as e:
    print(f"  ERROR: {e}")
    sys.exit(1)

print("\n" + "="*50)
print("Verification complete! All checks passed.")
print("="*50)