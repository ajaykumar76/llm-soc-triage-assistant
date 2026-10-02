"""
Embed all parsed ATT&CK techniques and store them in a local ChromaDB
collection for semantic retrieval.
"""
import json
import chromadb
from chromadb.utils import embedding_functions

with open("data/processed/techniques.json", encoding="utf-8") as f:
    techniques = json.load(f)

print(f"Loaded {len(techniques)} techniques")

# Local, free sentence-transformer embedding model (downloads once, ~90MB)
embed_fn = embedding_functions.SentenceTransformerEmbeddingFunction(
    model_name="all-MiniLM-L6-v2"
)

client = chromadb.PersistentClient(path="data/processed/chroma_db")

# Fresh collection each time this script runs
try:
    client.delete_collection("attack_techniques")
except Exception:
    pass

collection = client.create_collection(
    name="attack_techniques",
    embedding_function=embed_fn,
)

# Build the text that gets embedded for each technique: name + description
# gives the embedding model the most useful signal for matching alert text
documents = []
metadatas = []
ids = []
for t in techniques:
    text = f"{t['name']}. {t['description']}"
    documents.append(text)
    metadatas.append({
        "id": t["id"],
        "name": t["name"],
        "tactics": ", ".join(t["tactics"]),
    })
    ids.append(t["id"])

print("Embedding and indexing (this may take a minute on first run)...")
# Add in batches to avoid overwhelming memory
BATCH = 100
for i in range(0, len(documents), BATCH):
    collection.add(
        documents=documents[i:i + BATCH],
        metadatas=metadatas[i:i + BATCH],
        ids=ids[i:i + BATCH],
    )
    print(f"  Indexed {min(i + BATCH, len(documents))}/{len(documents)}")

print(f"\nDone. Collection has {collection.count()} techniques indexed.")

# --- Quick sanity test: search for something and see if results make sense ---
test_queries = [
    "attacker used phishing email to gain initial access",
    "suspicious PowerShell script execution on endpoint",
    "data exfiltration over DNS tunneling",
]

print("\n=== Sanity check: sample retrievals ===")
for q in test_queries:
    results = collection.query(query_texts=[q], n_results=3)
    print(f"\nQuery: '{q}'")
    for j in range(len(results["ids"][0])):
        meta = results["metadatas"][0][j]
        dist = results["distances"][0][j]
        print(f"  {meta['id']} - {meta['name']} (distance={dist:.3f})")