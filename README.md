# agent-incident-radar

Maps recent public AI agent incidents to an agent security standard's controls, flags where a requirement's wording leaves an opening, and drafts proposed changes for the next quarterly update.

Demo page: https://pranavgudise.dev/agent-incident-radar/

## What it does

1. **Fetch.** Downloads the AI Incident Database weekly snapshot and keeps every incident first reported from September 1 to November 30, 2026 (187 incidents). Downloads the public AIUC-1 standard and splits it into its 50 active requirements.
2. **Triage.** Sorts each incident by title and description: an agent took an action, data or credentials were exposed, harmful or false output, an attacker used an AI agent, or out of scope (deepfakes, surveillance, vehicles, personal chatbot use).
3. **Map.** Each incident with a deployed agent (61) is read with its reports and mapped to the requirements that apply. Every mapping carries a quote from the requirement and a quote from the incident, and says whether the requirement as written would have prevented it (covered), applies but leaves an opening (partial), or nothing applies (gap).
4. **Check.** Code checks every quote against the source text, every ID against the active requirement list, and drops anything that fails. A failed case is rerun once.
5. **Propose.** The partial and gap cases are grouped into draft changes for the next quarterly release, each with the incidents behind it, draft wording, and the evidence an auditor could ask for. A person accepts or rejects each one on the demo page.

## Result on the September to November 2026 quarter

- 187 incidents read, 61 involve a deployed AI agent or AI product. 20 where an attacker ran the agent (8 the model declined to classify) and 106 out of scope are listed on the page with a reason.
- 2 covered as written, 59 leave an opening, 0 with no requirement at all.
- 8 draft changes, backed by 43 of the 61 incidents.
- 0 mappings and 0 proposals failed the code checks after one rerun.
- Live run cost about $2.25 in API calls (Message Batches, cached system prompt).

## Run it

```
pip install -r requirements.txt
python scripts/fetch_standard.py
python scripts/fetch_incidents.py
python scripts/parse_standard.py
python scripts/radar.py --replay     # rebuild results from the recorded runs, no API calls
python scripts/build_demo.py
```

`python scripts/radar.py all` runs triage, map and propose live (needs `ANTHROPIC_API_KEY`). The GitHub Actions workflow `radar` runs any stage on demand and commits the results.

## Data

- Incidents: [AI Incident Database](https://incidentdatabase.ai/), CC BY-SA 4.0. `data/incidents.json` keeps the titles, descriptions and report links for the quarter. Full report text is fetched at run time and not stored here.
- Requirements: the public AIUC-1 standard at standard.aiuc-1.com, quoted briefly. The full text is fetched at run time and not stored here.
- Mappings and drafts: Claude Opus 5.5. Nothing is synthetic. Not affiliated with AIUC.
