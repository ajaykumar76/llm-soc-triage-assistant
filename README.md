# LLM-Powered SOC Triage Assistant: Retrieval-Augmented Alert Analysis with MITRE ATT&CK, Running Fully Locally

A local, offline alert-triage tool: given a raw SOC alert, it extracts IOCs, retrieves relevant MITRE ATT&CK techniques via semantic search, and uses a local LLM to draft a structured triage summary — then validates every cited technique ID against the real ATT&CK framework to catch hallucinations. Runs entirely on a laptop CPU with no cloud API, no API key, and no cost.

## Key findings

1. **Zero hallucinated technique IDs across 10 evaluation cases.** Every ID the model cited was a real, valid ATT&CK technique — the validation step (and the retrieval-constrained prompt) appears effective at preventing invented IDs, which is the single most important failure mode for a tool like this.
2. **Technique identification accuracy: 50% (5/10).** The model reliably handles common, well-known patterns (phishing, brute force, credential theft) but consistently misses less obvious ones — persistence mechanisms, DNS-based exfiltration, and ransomware.
3. **The model cannot recognize benign activity.** Given a routine vulnerability scan with explicitly "no exploitation attempts detected," it still cited multiple ATT&CK techniques rather than flagging the alert as non-malicious. This is a meaningful limitation for any real deployment, where false alarms carry a real operational cost.
4. **Retrieval quality is strong but not infallible.** Manual spot checks against the retrieval layer alone (independent of the LLM) returned highly relevant techniques for unambiguous queries (e.g., "PowerShell execution" correctly surfaced `T1059.001` as the #1 result), but a multi-signal alert (e.g., a phishing email *delivering* a PowerShell payload) sometimes only surfaces techniques for one aspect of the attack, starving the LLM of the full candidate set it would need.

## Architecture

```
Alert text
   |
   |-- Regex IOC extraction (IPs, hashes, domains)
   |
   |-- Semantic retrieval (sentence-transformers embeddings + ChromaDB)
   |        over all 697 current MITRE ATT&CK Enterprise techniques
   |        -> top 5 candidate techniques
   |
   |-- Local LLM (Llama 3.2, via Ollama) generates a structured JSON
   |        triage summary, constrained to only cite candidate IDs
   |
   |-- Validation: every cited technique ID is checked against the
            real ATT&CK technique list; anything else is flagged
            as a hallucination
```

Nothing in this pipeline calls an external API — the embedding model, the vector database, and the LLM all run locally.

## Components

| Component | Tool | Why |
|---|---|---|
| Knowledge base | MITRE ATT&CK Enterprise (STIX bundle) | 697 current techniques across 14 tactics, official source |
| Embeddings | `sentence-transformers` (all-MiniLM-L6-v2) | Free, local, no API dependency |
| Vector store | ChromaDB (persistent, local) | Simple, no server setup required |
| LLM | Llama 3.2 (3B) via Ollama | Runs on CPU, no API key or billing needed |
| IOC extraction | Regex (IPs, hashes, domains) | Lightweight, deterministic, no model needed for structured patterns |

## Evaluation

A 10-case labeled test set was built covering phishing, brute force, scheduled-task persistence, DNS exfiltration, drive-by downloads, a deliberately benign scan, account compromise, ransomware, a phishing report, and process injection with credential theft. Each case has an expected set of ATT&CK technique IDs (or an empty set, for the benign case) and a minimum expected severity.

Scoring counts a "hit" if the model's prediction matches the expected technique either exactly or at the parent-technique level (e.g., predicting `T1204.002` correctly counts toward an expected `T1204`), since sub-technique-level precision is a reasonable analyst judgment call, not an error.

### Results

| Metric | Score |
|---|---|
| Technique identification accuracy | 50.0% (5/10) |
| Hallucination rate | 0.0% (0/10) |
| Severity calibration (≥ expected minimum) | 100.0% (10/10) |

### Per-case detail

| Case | Scenario | Result | Expected | Predicted |
|---|---|---|---|---|
| 1 | Phishing → encoded PowerShell → C2 | Hit | T1059.001, T1566 | T1059.001, T1546.007 |
| 2 | SSH brute force, successful login | Hit | T1110 | T1021.004, T1110, T1499.002, T1563.001 |
| 3 | Suspicious scheduled task at startup | **Miss** | T1053, T1547 | T1037.001, T1543.003, T1546.013 |
| 4 | DNS tunneling exfiltration | **Miss** | T1048, T1071.004 | T1557.001, T1596.001 |
| 5 | Drive-by download + file enumeration | Hit | T1083, T1204 | T1127.002, T1204.002, T1546.001 |
| 6 | Benign vulnerability scan, no exploitation | **Miss** | (none — benign) | T1016, T1595.002 |
| 7 | Anomalous service account access | **Miss** | T1021, T1078 | T1003.001, T1003.005, T1003.006, T1556.001 |
| 8 | Ransomware quarantined pre-execution | **Miss** | T1486 | T1070.004, T1564.012 |
| 9 | Reported phishing email (user-submitted) | Hit | T1566, T1598 | T1078.002, T1566.002 |
| 10 | Process injection + credential theft via USB | Hit | T1055, T1091, T1555 | T1055, T1546.010, T1546.012 |

Severity was appropriately calibrated in every case (never under-called relative to the expected minimum), though for the benign case (6) this cuts the wrong way: "appropriately high" severity on a case that should have been flagged "low/benign" is itself the problem, not a success.

## What the failures have in common

The model's misses cluster around **persistence, exfiltration, and impact** techniques (cases 3, 4, 8), and it never correctly abstains on a genuinely benign alert (case 6). By contrast, it performs well on **initial access and credential-related** techniques (cases 1, 2, 5, 9, 10). This suggests the retrieval and/or the underlying model's technique-level knowledge is stronger for commonly-discussed attack vectors (phishing, brute force) than for more specific or less-publicized technique categories — and that the system has no real mechanism for recognizing "nothing is wrong here," since it is only ever asked to pick from retrieved candidates rather than to first judge whether the alert is malicious at all.

## Limitations

- **Small evaluation set.** 10 cases is enough to characterize rough behavior and catch gross failures (like hallucination), but not enough to draw statistically confident conclusions about the exact accuracy rate.
- **Hand-written alerts.** All 10 evaluation alerts were authored by me based on common, well-documented attack patterns, not sampled from a real alert stream — there's a built-in risk that I unconsciously wrote them in a way the pipeline handles well or poorly.
- **No "benign" option in the prompt design.** The system prompt never explicitly instructs the model that an alert might require no technique citation at all; this is a likely fixable cause of the case 6 failure and worth testing directly.
- **Small local model.** Llama 3.2 (3B parameters) is far smaller than hosted frontier models. A larger model would likely perform better on technique identification, at the cost of speed and hardware requirements.
- **Single evaluation run**, one model, one retrieval configuration (top-5 candidates). Retrieval depth (n_results) and prompt wording were not systematically swept.

## Future work

- Add an explicit "no malicious activity identified" path to the system prompt and re-test case 6 and similar benign scenarios
- Sweep retrieval depth (n_results = 5, 8, 12) to check whether missing techniques (like case 4's DNS exfiltration) are a retrieval problem or a generation problem
- Expand the evaluation set to 30-50 cases, ideally sourced from public incident reports rather than self-authored
- Compare against a larger local model (e.g., a 7-8B parameter model) to measure the accuracy/speed trade-off
- Add a lightweight web UI (Streamlit) so the tool can be demoed interactively rather than only via script

## How to run

```bash
# 1. Install Ollama (https://ollama.com) and pull a model
ollama pull llama3.2

# 2. Set up the Python environment
python -m venv venv
# Windows: venv\Scripts\activate    Linux/Mac: source venv/bin/activate
pip install ollama chromadb sentence-transformers pandas numpy
```

1. Download the MITRE ATT&CK Enterprise STIX bundle into `data/raw/enterprise-attack.json`:
   ```
   https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json
   ```
2. Run the scripts in order:

| Script | What it does |
|---|---|
| `src/01_parse_attack.py` | Parses the STIX bundle into a clean technique list |
| `src/02_build_index.py` | Embeds all techniques and builds the ChromaDB retrieval index |
| `src/triage_lib.py` | Core pipeline: IOC extraction, retrieval, LLM call, validation (importable module) |
| `src/04_evaluate.py` | Runs the labeled evaluation set and reports accuracy, hallucination rate, and severity calibration |

Requires Python 3.10+, about 8 GB of RAM, and a working Ollama installation. No API key, no billing, no internet connection required after initial setup.

## Reference

MITRE ATT&CK®: https://attack.mitre.org
</ENDOFFILE
echo "done"
