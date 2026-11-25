import sys
sys.path.insert(0, 'C:\\Users\\ADMIN\\Desktop\\phishtrace')

with open('C:\\Users\\ADMIN\\Desktop\\phishtrace\\src\\phishtrace\\scoring.py', 'r', encoding='utf-8') as f:
    content = f.read()

print('Has pdf_text_credential in groups:', 'groups["pdf_text_credential"]' in content)
print('Has pdf_embedded_file in groups:', 'groups["pdf_embedded_file"]' in content)
print('Has pdf_obfuscated in groups:', 'groups["pdf_obfuscated"]' in content)
print('Has pdf_parse_anomaly in groups:', 'groups["pdf_parse_anomaly"]' in content)
print('Has ATTACHMENT_TEXT_CREDENTIAL:', 'ATTACHMENT_TEXT_CREDENTIAL' in content)
print('Has URL_LOOKALIKE_DOMAIN:', 'URL_LOOKALIKE_DOMAIN' in content)
print('Has VERDICT_FLOOR handling:', 'verdict_floor' in content)