import os
import shutil

src = r"C:\Users\ADMIN\Downloads\You're now using Gemini on web.eml"
dst_dir = r'C:\Users\ADMIN\Desktop\phishtrace\tests\fixtures\real'
dst = os.path.join(dst_dir, 'google_gemini_notification.eml')

with open(src, 'rb') as f:
    content = f.read()

content = content.replace(b'saishyampasupulate@gmail.com', b'user@example.net')
content = content.replace(b'for <saishyampasupulate@gmail.com>', b'for <user@example.net>')
content = content.replace(b'<saishyampasupulate@gmail.com>', b'<user@example.net>')

with open(dst, 'wb') as f:
    f.write(content)
print(f'Wrote {len(content)} bytes to {dst}')