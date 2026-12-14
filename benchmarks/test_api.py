import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# HF_TOKEN must be set in the environment (see .env.example).
os.environ.setdefault("HF_HOME", os.path.join(os.path.dirname(os.path.abspath(__file__)), ".hf_cache"))

import httpx

print("=== OpenCode API Test ===")
api_key = os.environ.get("OPENCODE_API_KEY", "")
if not api_key:
    raise SystemExit("Set OPENCODE_API_KEY in your environment before running this script")

try:
    r = httpx.post(
        "https://opencode.ai/zen/go/v1/chat/completions",
        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
        json={"model": "deepseek-v4-flash", "messages": [{"role": "user", "content": "Say hi"}], "max_tokens": 10},
        timeout=20,
    )
    data = r.json()
    if "error" in data:
        print(f"ERROR: {data}")
    else:
        content = data["choices"][0]["message"]["content"]
        print(f"SUCCESS: {content}")
except Exception as e:
    print(f"EXCEPTION: {e}")
