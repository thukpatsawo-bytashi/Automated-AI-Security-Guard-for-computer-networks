# Step 1: Repo Scaffold & Project Foundation

We are building an **Autonomous Incident Response Runbook Agent** with a 5-ring architecture:
1. **Ring 1:** Fast Incident Classifier (<100ms deterministic rule engine)
2. **Ring 2:** State Machine Planning Agent (Graph-based conditional runbook generation)
3. **Ring 3:** Mocked Execution Layer with Risk Gating & Human-in-the-loop approvals
4. **Ring 4:** Memory Layer (Vector + Relational store for past incident outcomes)
5. **Ring 5:** Audit Layer (HMAC-SHA256 signed tamper-evident event log)

---

## Proposed Changes

We will establish a modular directory structure under `d:/genai` to isolate each Ring and provide clean package boundaries.

### Project Structure

#### [NEW] [requirements.txt](file:///d:/genai/requirements.txt)
Core Python dependencies including `pydantic`, `langgraph`, `langchain-core`, `langchain-google-genai`, `chromadb`, `streamlit`, `pytest`, and `cryptography`.

#### [NEW] [config.py](file:///d:/genai/config.py)
Global configuration constants (file storage paths, HMAC secret keys, vector DB collection names, risk tier thresholds).

#### [NEW] [README.md](file:///d:/genai/README.md)
Portfolio case-study skeleton covering problem statement, system architecture, key design decisions (state machine vs LLM loops), and evaluation benchmarks.

#### [NEW] Modular Packages
- `agent/`: State machine nodes, schemas, classifier, and LLM planner.
- `tools/`: Mock security tool definitions (`rotate_credential`, `isolate_host`, `query_logs`, `notify_slack`).
- `memory/`: Relational (SQLite) and Vector (ChromaDB) incident stores.
- `audit/`: HMAC logger, payload signers, and verification audit tools.
- `dashboard/`: Streamlit interactive dashboard.
- `tests/`: Test suite for state machine execution, tool failure branching, audit tamper detection, and end-to-end evaluation.

---

## Verification Plan

### Automated Verification
1. Run directory tree inspection to confirm all modules and `__init__.py` files exist.
2. Run a Python environment verification script (`pytest` or standalone sanity check) to ensure dependencies can be imported cleanly.

### Manual Verification
- Review project layout and dependency set.
