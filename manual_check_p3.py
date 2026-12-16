import httpx

URL = "http://127.0.0.1:8000/v1/chat/completions"

def send(text):
    body = {"model": "test", "messages": [{"role": "user", "content": text}]}
    r = httpx.post(URL, json=body, timeout=30)
    print(f"\nPROMPT: {text}\nSTATUS: {r.status_code}\nBODY:   {r.json()}")

send("Draft a reply to rahul@x.com about his failed EMI")   # redact then restore
send("My PAN is ABCPE1234F, please help")                   # 400 blocked
send("Order ID 123456789012 status?")                       # passes untouched