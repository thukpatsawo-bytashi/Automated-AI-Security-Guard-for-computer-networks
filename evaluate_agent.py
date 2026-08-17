import sys
import json
import time
from pathlib import Path
from typing import List, Dict, Any

# Ensure project root in path
BASE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR))

from agent.classifier import FastClassifier, ClassificationResult
from agent.planner import RunbookPlanner
from agent.state_machine import RunbookExecutor
from agent.approval import ApprovalManager
from agent.schema import ExecutionStatus, NodeStatus, RiskTier
from tools.registry import tool_registry
from tools.mock_tools import ToolFailureSimulator
from memory.vector_store import vector_store
from memory.relational_store import relational_store
from audit.verifier import AuditVerifier, VerificationResult
from audit.logger import audit_logger

def run_evaluation_suite() -> Dict[str, Any]:
    print("=" * 80)
    print("      AUTONOMOUS INCIDENT RESPONSE AGENT - EVALUATION BENCHMARK SUITE")
    print("=" * 80)

    # 10 Scripted Benchmark Scenarios
    scenarios = [
        {
            "id": "SIM-01",
            "name": "Credential Leak - Standard Remediation",
            "payload": {"incident_id": "SIM-01", "alert_name": "API Key Leaked in Public Repo", "event_type": "failed_auth", "indicators": ["user_101"]},
            "expected_type": "COMPROMISED_CREDENTIAL",
            "action": "AUTO_RUN",
            "inject_failure": None
        },
        {
            "id": "SIM-02",
            "name": "Credential Rotation Failure -> Fallback",
            "payload": {"incident_id": "SIM-02", "alert_name": "Brute Force Auth Attack", "event_type": "failed_auth", "indicators": ["user_102"]},
            "expected_type": "COMPROMISED_CREDENTIAL",
            "action": "AUTO_RUN",
            "inject_failure": ("rotate_credential", "IAM Service Timeout")
        },
        {
            "id": "SIM-03",
            "name": "Credential Leak - Multiple Failed Logins",
            "payload": {"incident_id": "SIM-03", "alert_name": "Password Spraying Detected", "event_type": "failed_auth", "indicators": ["user_103"]},
            "expected_type": "COMPROMISED_CREDENTIAL",
            "action": "AUTO_RUN",
            "inject_failure": None
        },
        {
            "id": "SIM-04",
            "name": "Malware Outbreak - Approved Isolation",
            "payload": {"incident_id": "SIM-04", "alert_name": "Ransomware Alert", "event_type": "malware_detected", "indicators": ["srv-workstation-01"]},
            "expected_type": "MALWARE_OUTBREAK",
            "action": "APPROVE_HIGH_RISK",
            "inject_failure": None
        },
        {
            "id": "SIM-05",
            "name": "Malware Outbreak - Rejected Isolation -> Fallback",
            "payload": {"incident_id": "SIM-05", "alert_name": "EDR Ransomware Detection", "event_type": "malware_detected", "indicators": ["srv-db-01"]},
            "expected_type": "MALWARE_OUTBREAK",
            "action": "REJECT_HIGH_RISK",
            "inject_failure": None
        },
        {
            "id": "SIM-06",
            "name": "Malware Outbreak - Log Query Tool Failure",
            "payload": {"incident_id": "SIM-06", "alert_name": "Trojan Process Execution", "event_type": "malware_detected", "indicators": ["srv-web-02"]},
            "expected_type": "MALWARE_OUTBREAK",
            "action": "APPROVE_HIGH_RISK",
            "inject_failure": ("query_logs", "Log Search Timeout")
        },
        {
            "id": "SIM-07",
            "name": "Malware Outbreak - Memory-Biased Run",
            "payload": {"incident_id": "SIM-07", "alert_name": "EDR Ransomware Alert on Core DB", "event_type": "malware_detected", "indicators": ["srv-db-01"]},
            "expected_type": "MALWARE_OUTBREAK",
            "action": "AUTO_RUN",
            "inject_failure": None,
            "memory_precedent": "REJECTED_HOST_ISOLATION: On database host srv-db-01, human operator REJECTED host isolation because taking core DB servers offline causes outages. Always rotate service credentials instead."
        },
        {
            "id": "SIM-08",
            "name": "Data Exfiltration - S3 Bucket Lockdown",
            "payload": {"incident_id": "SIM-08", "alert_name": "Massive S3 Download", "event_type": "data_exfiltration", "indicators": ["s3-customer-data"]},
            "expected_type": "DATA_EXFILTRATION",
            "action": "AUTO_RUN",
            "inject_failure": None
        },
        {
            "id": "SIM-09",
            "name": "Data Exfiltration - Tool Failure Injection",
            "payload": {"incident_id": "SIM-09", "alert_name": "Data Leak Detection", "event_type": "data_exfiltration", "indicators": ["s3-internal-vault"]},
            "expected_type": "DATA_EXFILTRATION",
            "action": "AUTO_RUN",
            "inject_failure": ("notify_slack", "Slack API 500")
        },
        {
            "id": "SIM-10",
            "name": "General Triage - Unauthorized Access",
            "payload": {"incident_id": "SIM-10", "alert_name": "Suspicious Port Scan", "event_type": "port_scan", "indicators": ["10.0.0.88"]},
            "expected_type": "UNAUTHORIZED_ACCESS",
            "action": "AUTO_RUN",
            "inject_failure": None
        }
    ]

    results = []
    classification_correct = 0
    risk_calibration_correct = 0
    gating_interceptions = 0
    fallback_successes = 0
    total_latency_ms = 0.0

    audit_logger.clear()
    relational_store.clear()
    vector_store.reset()

    for idx, sim in enumerate(scenarios, start=1):
        ToolFailureSimulator.reset()
        if sim.get("inject_failure"):
            tool_err, msg = sim["inject_failure"]
            ToolFailureSimulator.set_failure(tool_err, msg)

        # 1. Ring 1 Fast Classification
        classification = FastClassifier.classify(sim["payload"])
        total_latency_ms += classification.latency_ms
        
        is_type_match = classification.incident_type == sim["expected_type"]
        if is_type_match:
            classification_correct += 1

        # 2. Ring 2 Plan Generation (with optional memory precedent)
        mem_ctx = sim.get("memory_precedent")
        plan_graph = RunbookPlanner.generate_plan(sim["payload"], classification, memory_context=mem_ctx)

        # Validate Risk Calibration (Check isolate_host is HIGH)
        is_calibrated = True
        for n_id, node in plan_graph.nodes.items():
            if node.tool_name == "isolate_host" and node.risk_tier != RiskTier.HIGH:
                is_calibrated = False
        if is_calibrated:
            risk_calibration_correct += 1

        # 3. Execution & Risk-Gating
        executor = RunbookExecutor(plan_graph, tool_runner=tool_registry.execute_tool)
        state = executor.run_until_complete_or_paused()

        if state.status == ExecutionStatus.PAUSED_APPROVAL:
            gating_interceptions += 1
            app_req = ApprovalManager.get_pending_approval(executor)
            
            if sim["action"] == "APPROVE_HIGH_RISK":
                state = ApprovalManager.process_decision(executor, app_req.node_id, approved=True)
            elif sim["action"] == "REJECT_HIGH_RISK":
                state = ApprovalManager.process_decision(executor, app_req.node_id, approved=False, rejection_reason="Operator rejection in test suite")

        # Check Fallback & Branch Accuracy
        is_completed = state.status == ExecutionStatus.COMPLETED
        if is_completed:
            fallback_successes += 1

        results.append({
            "sim_id": sim["id"],
            "name": sim["name"],
            "category": classification.incident_type,
            "classification_pass": is_type_match,
            "latency_ms": classification.latency_ms,
            "final_status": state.status.value,
            "steps_executed": len(state.history)
        })

    # 4. Ring 5 Audit Verification
    audit_res: VerificationResult = AuditVerifier.verify_log()

    avg_latency = round(total_latency_ms / len(scenarios), 2)
    cls_accuracy = round((classification_correct / len(scenarios)) * 100, 1)
    risk_calib_acc = round((risk_calibration_correct / len(scenarios)) * 100, 1)
    replan_acc = round((fallback_successes / len(scenarios)) * 100, 1)

    print("\n" + "-" * 80)
    print("      EVALUATION BENCHMARK METRICS SUMMARY")
    print("-" * 80)
    print("  * Total Scenarios Simulated:       " + str(len(scenarios)))
    print(f"  * Ring 1 Classification Accuracy:  {cls_accuracy}% (Target: 100%)")
    print(f"  * Ring 1 Average Latency:          {avg_latency} ms (Target: <100 ms)")
    print(f"  * Risk-Tier Calibration Accuracy:  {risk_calib_acc}% (Target: 100%)")
    print(f"  * High-Risk Gating Interceptions:  {gating_interceptions} events")
    print(f"  * Replan / Fallback Success Rate:  {replan_acc}% (Target: 100%)")
    print(f"  * HMAC Audit Chain Integrity:       {'100% VERIFIED' if audit_res.is_valid else 'FAILED'} ({audit_res.total_entries} signed events)")
    print("-" * 80)

    print("\nDetailed Scenario Breakdown:")
    print(f"{'ID':<8} | {'Scenario Name':<42} | {'Category':<22} | {'Status':<10}")
    print("-" * 88)
    for r in results:
        print(f"{r['sim_id']:<8} | {r['name']:<42} | {r['category']:<22} | {r['final_status']:<10}")

    summary_report = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "total_scenarios": len(scenarios),
        "metrics": {
            "classification_accuracy_pct": cls_accuracy,
            "avg_ring1_latency_ms": avg_latency,
            "risk_calibration_accuracy_pct": risk_calib_acc,
            "gating_interception_count": gating_interceptions,
            "replan_fallback_success_pct": replan_acc,
            "audit_chain_valid": audit_res.is_valid,
            "total_audit_events": audit_res.total_entries
        },
        "scenarios": results
    }

    report_path = BASE_DIR / "data" / "evaluation_report.json"
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(summary_report, f, indent=2)
        
    return summary_report

if __name__ == "__main__":
    run_evaluation_suite()
