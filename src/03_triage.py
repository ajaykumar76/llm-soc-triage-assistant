"""
Core triage pipeline: alert text -> IOC extraction -> ATT&CK retrieval ->
LLM-generated structured triage summary, with validation against real
technique IDs to catch hallucinations.
"""
import json
import re
import ollama
import chromadb
from chromadb.utils import embedding_functions

# --- Load the retrieval index ---
embed_fn = embedding_functions.SentenceTransformerEmbeddingFunction(
    model_name="all-MiniLM-L6-v2"
)
client = chromadb.PersistentClient(path="data/processed/chroma_db")
collection = client.get_collection("attack_techniques", embedding_function=embed_fn)

# Set of all valid technique IDs, used later to catch hallucinated IDs
with open("data/processed/techniques.json", encoding="utf-8") as f:
    all_techniques = json.load(f)
valid_ids = {t["id"] for t in all_techniques}

# --- IOC extraction (simple regex-based) ---
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
HASH_RE = re.compile(r"\b[a-fA-F0-9]{32,64}\b")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|ru|cn|info|biz|xyz|top|co|uk|de|tv)\b")

def extract_iocs(text):
    return {
        "ips": list(set(IP_RE.findall(text))),
        "hashes": list(set(HASH_RE.findall(text))),
        "domains": list(set(d for d in DOMAIN_RE.findall(text)
                            if not IP_RE.match(d))),  # avoid catching IPs as domains
    }

# --- Retrieve relevant ATT&CK techniques ---
def retrieve_techniques(alert_text, n=5):
    results = collection.query(query_texts=[alert_text], n_results=n)
    techniques = []
    for i in range(len(results["ids"][0])):
        techniques.append({
            "id": results["metadatas"][0][i]["id"],
            "name": results["metadatas"][0][i]["name"],
            "tactics": results["metadatas"][0][i]["tactics"],
        })
    return techniques

# --- Build the prompt and call the local LLM ---
SYSTEM_PROMPT = """You are a SOC triage assistant. Given an alert and a list of \
candidate MITRE ATT&CK techniques retrieved for it, produce a triage summary.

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
        return {"error": "Model did not return valid JSON", "raw": raw}

    # --- Validate: flag any technique ID the model invented ---
    cited = result.get("likely_techniques", [])
    hallucinated = [t for t in cited if t not in valid_ids]
    result["_hallucinated_ids"] = hallucinated
    result["_iocs"] = iocs
    result["_candidates_shown"] = [c["id"] for c in candidates]

    return result

# --- Quick manual test ---
if __name__ == "__main__":
    test_alert = (
        "Endpoint detection flagged powershell.exe spawning with an encoded "
        "command line argument, connecting outbound to 185.220.101.47 on port 443 "
        "shortly after a user opened an email attachment named invoice.docm."
    )

    print("Test alert:")
    print(test_alert)
    print("\nRunning triage...\n")

    result = triage_alert(test_alert)
    print(json.dumps(result, indent=2))