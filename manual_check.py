from app.detectors.regex_detector import RegexDetector  # adjust if needed

d = RegexDetector()

def show(text):
    print(f"\nTEXT: {text}")
    findings = d.detect(text)
    if not findings:
        print("  (nothing found)")
    for f in findings:
        print(f"  {f.type:15} {f.start:>3}-{f.end:<3} -> {text[f.start:f.end]!r}")

print("=== SHOULD BE CAUGHT ===")
show("Email rahul.verma@gmail.com or call 98765 43210")
show("My PAN is ABCPE1234F")
show("Card 4111 1111 1111 1111")
show("Key AKIAIOSFODNN7EXAMPLE")
show("-----BEGIN RSA PRIVATE KEY-----")
show("Reach me on +91-98765-43210")

print("\n=== SHOULD NOT BE CAUGHT (look-alikes) ===")
show("Order ID 123456789012")
show("Version 2.3.1, build 20240115")
show("Ticket #4521-8837-9921")
show("Invoice INV-2024-000123")

print("\n=== TRICKY ===")
show("Card 4111111111111111 and phone 9876543210")
show("a@b.com and c@d.com")
show("Email rahul@x.com, again rahul@x.com")

import random
from app.detectors.validators import verhoeff_valid

while True:
    n = str(random.randint(2, 9)) + "".join(str(random.randint(0, 9)) for _ in range(11))
    if verhoeff_valid(n):
        break

print("\n=== AADHAAR (synthetic, Verhoeff-valid) ===")
show(f"Aadhaar {n}")
show(f"Aadhaar {n[:4]} {n[4:8]} {n[8:]}")
bad = n[:-1] + str((int(n[-1]) + 1) % 10)
show(f"Aadhaar {bad}")   # one digit changed -> should NOT be caught