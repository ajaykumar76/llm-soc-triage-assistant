"""
Core triage pipeline: alert text -> IOC extraction -> ATT&CK retrieval ->
LLM-generated structured triage summary, with validation against real
technique IDs to catch hallucinations.
"""
import json
import re
from pathlib import Path

import ollama
import chromadb
from chromadb.utils import embedding_functions

embed_fn = embedding_functions.SentenceTransformerEmbeddingFunction(
    model_name="all-MiniLM-L6-v2"
)
ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "data" / "processed"
client = chromadb.PersistentClient(path=str(DATA_DIR / "chroma_db"))
collection = client.get_collection("attack_techniques", embedding_function=embed_fn)

with (DATA_DIR / "techniques.json").open(encoding="utf-8") as f:
    all_techniques = json.load(f)
valid_ids = {t["id"] for t in all_techniques}

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
HASH_RE = re.compile(r"\b[a-fA-F0-9]{32,64}\b")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|ru|cn|info|biz|xyz|top|co|uk|de|tv)\b")
TID_RE = re.compile(r"T\d{4}(?:\.\d{3})?")

def extract_iocs(text):
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Alert text must be a non-empty string.")
    return {
        "ips": sorted(set(IP_RE.findall(text))),
        "hashes": sorted(set(HASH_RE.findall(text))),
        "domains": sorted(set(DOMAIN_RE.findall(text))),
    }

def retrieve_techniques(alert_text, n=5):
    if not isinstance(alert_text, str) or not alert_text.strip():
        raise ValueError("Alert text must be a non-empty string.")
    if isinstance(n, bool) or not isinstance(n, int) or n < 1:
        raise ValueError("n must be a positive integer.")
    results = collection.query(query_texts=[alert_text], n_results=n)
    techniques = []
    for i in range(len(results["ids"][0])):
        techniques.append({
            "id": results["metadatas"][0][i]["id"],
            "name": results["metadatas"][0][i]["name"],
            "tactics": results["metadatas"][0][i]["tactics"],
        })
    return techniques

SYSTEM_PROMPT = """You are a SOC triage assistant. Given an alert and a list of candidate MITRE ATT&CK techniques retrieved for it, produce a triage summary.

Rules:
- Only reference technique IDs from the candidate list provided. Never invent an ID.
- If none of the candidates genuinely fit, say so instead of forcing a match.
- Respond with ONLY valid JSON, no other text, in exactly this shape:
{
  "severity": "low" | "medium" | "high" | "critical",
  "likely_techniques": ["Txxxx", ...],
  "summary": "one or two sentence plain-English summary of what happened",
  "evidence": "what in the alert text supports this assessment",
  "recommended_action": "concrete next step for an analyst",
  "confidence": "low" | "medium" | "high"
}"""

def triage_alert(alert_text, model="llama3.2"):
    iocs = extract_iocs(alert_text)
    candidates = retrieve_techniques(alert_text)
    candidate_ids = {c["id"] for c in candidates}

    candidate_text = "\n".join(
        f"- {c['id']}: {c['name']} (tactics: {c['tactics']})" for c in candidates
    )

    user_prompt = f"""Alert:
{alert_text}

Extracted IOCs: {json.dumps(iocs)}

Candidate ATT&CK techniques (retrieved by similarity, may include irrelevant ones):
{candidate_text}

Produce the triage summary as JSON."""

    response = ollama.chat(
        model=model,
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ],
        format="json",
    )
    raw = response["message"]["content"]

    try:
        result = json.loads(raw)
    except json.JSONDecodeError:
        return {"error": "Model did not return valid JSON"}

    if not isinstance(result, dict):
        return {"error": "Model response must be a JSON object."}

    raw_techniques = result.get("likely_techniques", [])
    if not isinstance(raw_techniques, list):
        return {"error": "Model response has an invalid likely_techniques field."}

    parsed_ids, invalid_ids = [], []
    for item in raw_techniques:
        value = str(item).strip()
        if TID_RE.fullmatch(value):
            parsed_ids.append(value)
        else:
            invalid_ids.append(value)

    hallucinated = [t for t in parsed_ids if t not in valid_ids]
    not_retrieved = [t for t in parsed_ids if t in valid_ids and t not in candidate_ids]
    result["likely_techniques"] = [t for t in parsed_ids if t in valid_ids and t in candidate_ids]
    result["_invalid_technique_values"] = invalid_ids
    result["_not_retrieved_ids"] = not_retrieved
    result["_hallucinated_ids"] = hallucinated
    result["_iocs"] = iocs
    result["_candidates_shown"] = [c["id"] for c in candidates]

    return result