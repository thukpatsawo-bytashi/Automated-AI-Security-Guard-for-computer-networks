# Autonomous Incident Response Runbook Agent

> A production-grade, portfolio-scale agentic system that transforms raw security incident alerts into deterministic, graph-based state machine runbooks — auto-executing low-risk steps, pausing for human approval on high-risk actions, learning from past incident memories, and cryptographically signing every action with HMAC-SHA256.

---

## 🎯 Problem Statement

Free-form LLM chatbots fail in Security Operations Center (SOC) environments for three critical reasons:
1. **Unbounded Execution Loops:** Free-form LLM loops can hallucinate infinite tool-calling loops or get stuck when a tool fails.
2. **Ungated High-Risk Actions:** Autonomous LLMs can accidentally execute destructive actions (such as isolating a core production database host) without human authorization.
3. **Lack of Forensic Auditability:** Unstructured text logs cannot prove that an incident timeline hasn't been modified post-breach.

### The Solution: A 5-Ring Hybrid State-Machine Architecture
Instead of allowing free-form LLM tool loops, this project uses the LLM as a **State Machine Planner** (Ring 2). The LLM generates an explicit, bounded graph (`PlanGraph`) with typed nodes, risk tiers, and explicit `on_success` / `on_failure` fallback transitions. The **Execution Engine** (Ring 3) traverses the graph deterministically, auto-executes low-risk tools, pauses at high-risk checkpoints, and logs every state change to an append-only **HMAC-SHA256 Audit Trail** (Ring 5).

---

## 🏗️ System Architecture (The 5 Rings)

```mermaid
flowchart TD
    Payload[Alert / Incident Payload] --> R1[Ring 1: Fast Classifier <100ms]
    R1 --> Template[Runbook Template Selected]
    
    Template --> R2[Ring 2: LLM State Machine Planner]
    R4_Mem[(Ring 4: Memory Layer\nSQLite + ChromaDB)] <-->|Past Precedents| R2
    
    R2 --> PlanGraph[Executable PlanGraph State Machine]
    PlanGraph --> R3{Ring 3: Execution Layer & Risk Gate}
    
    R3 -->|LOW / MEDIUM Risk| Exec[Auto-Execute Sandboxed Tools]
    R3 -->|HIGH Risk| Gate[Pause for Human Approval]
    
    Gate -->|Human Approved| Exec
    Gate -->|Human Rejected| Fallback[Branch to on_failure Fallback]
    Exec -->|Tool Failure| Fallback
    
    Exec --> R5[Ring 5: Cryptographic Audit Layer\nHMAC-SHA256 Block Chain]
    Gate --> R5
    Fallback --> R5
```

### Ring Breakdown
- **Ring 1 (Fast Classification):** Deterministic, rule-based classifier (<10ms execution) selecting target runbook templates without LLM latency.
- **Ring 2 (Planning Agent):** Gemini-powered LLM planner generating structured Pydantic `PlanGraph` state machines with graph validation.
- **Ring 3 (Execution Layer & Risk Gate):** State machine executor engine enforcing human approval checkpoints for `HIGH` risk actions (`isolate_host`).
- **Ring 4 (Memory Layer):** Dual relational (**SQLite**) and vector (**ChromaDB**) stores indexing past execution outcomes and human overrides to bias future plan generation.
- **Ring 5 (Audit Layer):** Cryptographically signed HMAC-SHA256 append-only block chain (`data/audit_trail.jsonl`) with instant tamper detection.

---

## 🔑 Key Design Decisions

### 1. Explicit State Machine Graphs vs. Free-Form LLM Loops
Free-form agent loops (e.g. ReAct loops) are vulnerable to infinite recursion and non-deterministic behavior. By enforcing a **State Machine Graph** schema (`PlanNode`, `PlanGraph`), every state transition (`on_success`, `on_failure`) is explicitly defined prior to execution. If a tool fails or a human rejects a step, the executor follows a pre-computed fallback branch instead of guessing what to do next.

### 2. Authoritative Risk-Tier Calibration
LLMs can misjudge action severity. In this architecture, tool risk tiers are governed by an **Authoritative Tool Registry** (`tools/registry.py`):
- `LOW`: Read-only queries and notifications (`query_logs`, `notify_slack`). Auto-executed.
- `MEDIUM`: Reversible credential state changes (`rotate_credential`). Auto-executed with audit notification.
- `HIGH`: Destructive or disruptive network changes (`isolate_host`). **Blocked until explicit human authorization.**

The graph validator (`validate_plan_graph`) automatically overrides LLM risk tier discrepancies to ensure safety rules cannot be bypassed.

### 3. Memory-Biased Plan Regeneration
When an operator rejects a high-risk action (e.g. rejecting host isolation on `srv-db-01` because it causes database downtime), the decision is stored in **ChromaDB**. When a similar incident occurs in the future, the planner retrieves this precedent and directly generates a safer alternative path (e.g., service credential rotation) as the primary plan.

### 4. Cryptographic HMAC-SHA256 Block Chaining
Every audit log record encodes `previous_signature`, forming an immutable hash chain:
$$\text{HMAC-SHA256}(K, \text{previous\_signature} \parallel \text{canonical\_json}(\text{event}))$$
Any modification to log entry fields, sequence order, or signatures breaks the chain and is immediately flagged by `AuditVerifier`.

---

## 📊 Evaluation Benchmarks

The system was evaluated against a benchmark suite of **10 scripted end-to-end incident simulations** (`evaluate_agent.py`) covering Credential Leakage, Ransomware Outbreaks, Data Exfiltration, Tool Failures, and Operator Rejections:

| Metric | Target | Benchmark Result | Status |
| :--- | :--- | :--- | :--- |
| **Ring 1 Classification Accuracy** | 100% | **100.0%** | ✅ PASS |
| **Ring 1 Average Latency** | < 100 ms | **0.00 ms** | ✅ PASS |
| **Risk-Tier Calibration Accuracy** | 100% | **100.0%** | ✅ PASS |
| **Human Risk-Gating Interception Rate** | 100% Gating | **2 / 2 High-Risk Actions Intercepted** | ✅ PASS |
| **Replan / Fallback Execution Accuracy** | 100% | **100.0%** | ✅ PASS |
| **HMAC Audit Chain Integrity** | 100% Valid | **100% VERIFIED (43 Signed Events)** | ✅ PASS |
| **Automated Test Suite Coverage** | 100% Pass | **27 / 27 Unit Tests Passed** | ✅ PASS |

---

## 💻 Quickstart & Instructions

### 1. Environment Setup
```bash
# Virtual environment setup
python -m venv venv

# Windows activate:
.\venv\Scripts\activate
# Linux/macOS activate:
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

### 2. Interactive Terminal Approval Runner (CLI)
Run incident remediation with human-in-the-loop terminal prompts:
```bash
python cli_approval.py --scenario malware
```

### 3. Interactive Streamlit Dashboard
Launch the web interface to view live plan graphs, pending approval cards, vector memory search, and HMAC audit trail status:
```bash
streamlit run dashboard/app.py
```

### 4. Memory Biasing Demonstration
Run the Before vs After Memory demonstration script:
```bash
python demo_memory_bias.py
```

### 5. Benchmark Evaluation Suite
Run the 10-scenario simulation benchmark suite:
```bash
python evaluate_agent.py
```

### 6. Automated Unit Tests
Run full pytest test suite (27 tests):
```bash
pytest tests/
```

---

## 🎥 System Demo
![System Demo Placeholder](docs/demo.png)
