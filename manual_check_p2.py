from app.detectors.regex_detector import RegexDetector
from app.detectors.base import Finding
from app import policy, redactor

d = RegexDetector()
pol = policy.load_policy()

def run(text, fake_llm_reply=None):
    findings = d.detect(text)
    action = policy.overall_action(findings, pol)
    print(f"\nTEXT:   {text}")
    print(f"FOUND:  {[f.type for f in findings]}")
    print(f"ACTION: {action}")
    if action == "redact":
        clean, vault = redactor.redact(text, findings, pol)
        print(f"CLEAN:  {clean}")
        print(f"VAULT:  {vault}")
        if fake_llm_reply is None:
            fake_llm_reply = clean            # echo back
        restored = redactor.restore(fake_llm_reply, vault)
        print(f"LLM:    {fake_llm_reply}")
        print(f"BACK:   {restored}")
        print(f"ROUND TRIP OK: {redactor.restore(clean, vault) == text}")

print("=== REDACT ===")
run("Email rahul@x.com and amit@y.com")
run("Mail rahul@x.com, again rahul@x.com")
run("Call 98765 43210 or email a@b.com")

print("\n=== BLOCK WINS ===")
run("Email rahul@x.com, PAN ABCPE1234F")
run("Key AKIAIOSFODNN7EXAMPLE and email a@b.com")

print("\n=== ALLOW ===")
run("Order ID 123456789012, version 2.3.1")

print("\n=== MESSY LLM REPLIES ===")
run("Email rahul@x.com", fake_llm_reply="Sure, I'll write to <EMAIL_1> today.")
run("Email rahul@x.com", fake_llm_reply="I wrote to the customer.")        # placeholder dropped
run("Email rahul@x.com", fake_llm_reply="Writing to <email_1> and <EMAIL_9>")  # rewritten and invented

print("\n=== UNKNOWN TYPE (fail closed) ===")
print(policy.overall_action([Finding("PASSPORT", 0, 8, 1.0, "AB1234567")], pol))