"""
Parse the MITRE ATT&CK Enterprise STIX bundle into a clean, flat list of
techniques: ID, name, description, and associated tactics.
"""
import json
from pathlib import Path

with open("data/raw/enterprise-attack.json", encoding="utf-8") as f:
    bundle = json.load(f)

objects = bundle["objects"]
print(f"Total STIX objects in bundle: {len(objects):,}")

# Techniques are attack-pattern objects that are not deprecated/revoked
techniques = []
for obj in objects:
    if obj.get("type") != "attack-pattern":
        continue
    if obj.get("revoked") or obj.get("x_mitre_deprecated"):
        continue

    # External ID (e.g. T1059) lives in external_references
    attack_id = None
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            attack_id = ref.get("external_id")
            break
    if not attack_id:
        continue

    # Tactics (kill chain phases)
    tactics = [p["phase_name"] for p in obj.get("kill_chain_phases", [])
               if p.get("kill_chain_name") == "mitre-attack"]

    techniques.append({
        "id": attack_id,
        "name": obj.get("name", ""),
        "description": obj.get("description", "").split("\n")[0][:500],  # first paragraph, capped
        "tactics": tactics,
        "platforms": obj.get("x_mitre_platforms", []),
    })

techniques.sort(key=lambda t: t["id"])

print(f"Parsed {len(techniques)} techniques")
print(f"\nSample technique:")
print(json.dumps(techniques[0], indent=2))

out_path = Path("data/processed/techniques.json")
out_path.parent.mkdir(parents=True, exist_ok=True)
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(techniques, f, indent=2)
print(f"\nSaved {len(techniques)} techniques to {out_path}")

# Quick stats
all_tactics = set()
for t in techniques:
    all_tactics.update(t["tactics"])
print(f"\nDistinct tactics covered: {len(all_tactics)}")
print(sorted(all_tactics))