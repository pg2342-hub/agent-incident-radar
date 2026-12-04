"""Download the public AIUC-1 standard text (llms.txt index, full text, changelog)."""
import os, requests
OUT = "data/work/standard"
os.makedirs(OUT, exist_ok=True)
for name in ["llms.txt", "llms-full.txt", "changelog.md"]:
    r = requests.get(f"https://standard.aiuc-1.com/{name}", timeout=60,
                     headers={"User-Agent": "agent-incident-radar (research)"})
    r.raise_for_status()
    open(f"{OUT}/{name}", "w").write(r.text)
    print(name, len(r.text))
