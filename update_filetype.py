with open('src/phishtrace/filetype.py', 'r') as f:
    content = f.read()

# Find and replace the specific pattern
old_pattern = '''if sample.startswith((b"<!doctype html", b"<html", b"<head", b"<body", b"<script")):
        return "html"
    if sample.startswith((b"#!", b"#!")):'''

new_pattern = '''if sample.startswith((b"<!doctype html", b"<html", b"<head", b"<body", b"<script")):
        return "html"
    if b"<svg" in sample[:1024]:
        return "svg"
    if sample.startswith((b"#!", b"#!")):'''

if old_pattern in content:
    content = content.replace(old_pattern, new_pattern)
    with open('src/phishtrace/filetype.py', 'w') as f:
        f.write(content)
    print("Updated successfully")
else:
    print("Pattern not found!")