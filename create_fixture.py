#!/usr/bin/env python3
"""Create the Google Gemini fixture file with sanitized email addresses."""
import re

# Read the original file
src_path = r"C:\Users\ADMIN\Downloads\You're now using Gemini on web.eml"
dst_path = r"C:\Users\ADMIN\Desktop\phishtrace\tests\fixtures\real\google_gemini_notification.eml"

with open(src_path, 'rb') as f:
    content = f.read()

# Replace email addresses with user@example.net
content = content.replace(b'saishyampasupulate@gmail.com', b'user@example.net')
content = content.replace(b'for <saishyampasupulate@gmail.com>', b'for <user@example.net>')
content = content.replace(b'<saishyampasupulate@gmail.com>', b'<user@example.net>')

with open(dst_path, 'wb') as f:
    f.write(content)
print(f"Created fixture at {dst_path}")