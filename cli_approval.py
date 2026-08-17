import sys
import json
import argparse
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))

from agent.classifier import FastClassifier
from agent.planner import RunbookPlanner
from agent.state_machine import RunbookExecutor
from agent.approval import ApprovalManager, ApprovalRequest
from agent.schema import ExecutionStatus, NodeStatus
from tools.registry import tool_registry

def print_banner():
    print("=" * 80)
    print("      AUTONOMOUS INCIDENT RESPONSE RUNBOOK AGENT - HUMAN RISK GATE CLI")
    print("=" * 80)

def run_interactive_incident(payload: dict, auto_approve: bool = False, auto_reject: bool = False):
    print_banner()
    print(f"\n[+] Incoming Incident: {payload.get('incident_id')} | Alert: '{payload.get('alert_name')}'")
    
    # Ring 1: Fast Classification
    classification = FastClassifier.classify(payload)
    print(f"\n[Ring 1 Fast Classifier] ({classification.latency_ms:.2f} ms)")
    print(f"  Category: {classification.incident_type} (Confidence: {classification.confidence * 100:.0f}%)")
    print(f"  Rule:     {classification.matched_rule}")
    
    # Ring 2: Plan Generation
    print("\n[Ring 2 LLM Planner] Generating executable PlanGraph state machine...")
    plan_graph = RunbookPlanner.generate_plan(payload, classification)
    print(f"  Plan ID:      {plan_graph.incident_id}")
    print(f"  Start Step:   {plan_graph.start_node_id}")
    print(f"  Total Nodes:  {len(plan_graph.nodes)}")
    
    # Ring 3: Execution Layer
    print("\n[Ring 3 Execution Layer] Starting runbook state machine executor...\n" + "-" * 80)
    executor = RunbookExecutor(plan_graph, tool_runner=tool_registry.execute_tool)
    
    while True:
        state = executor.run_until_complete_or_paused()
        
        if state.status == ExecutionStatus.PAUSED_APPROVAL:
            approval_req: ApprovalRequest = ApprovalManager.get_pending_approval(executor)
            print("\n" + "!" * 80)
            print("  !!! HUMAN APPROVAL REQUIRED - HIGH RISK STEP GATED !!!")
            print("!" * 80)
            print(f"  Incident ID:   {approval_req.incident_id}")
            print(f"  Step Name:     {approval_req.name} ({approval_req.node_id})")
            print(f"  Action Tool:   {approval_req.tool_name}")
            print(f"  Parameters:    {json.dumps(approval_req.tool_args)}")
            print(f"  Risk Tier:     [{approval_req.risk_tier.value}] (HIGH IMPACT / POTENTIALLY DESTRUCTIVE)")
            print(f"  LLM Reasoning: {approval_req.reasoning}")
            print(f"  On Success:    -> Next step: {approval_req.on_success}")
            print(f"  On Failure:    -> Fallback path: {approval_req.on_failure}")
            print("-" * 80)
            
            if auto_approve:
                choice = 'y'
                print("  [Auto-Approve Flag Active] Automatically approving high-risk action...")
            elif auto_reject:
                choice = 'n'
                print("  [Auto-Reject Flag Active] Automatically rejecting high-risk action...")
            else:
                try:
                    choice = input("\nDo you approve executing this HIGH risk action? [y/N]: ").strip().lower()
                except EOFError:
                    choice = 'n'
            
            if choice == 'y':
                print("\n[+] Action APPROVED by human operator. Resuming primary path...")
                ApprovalManager.process_decision(executor, approval_req.node_id, approved=True)
            else:
                reason = "Operator rejected high-risk action via CLI"
                print(f"\n[-] Action REJECTED by human operator. Routing to fallback path '{approval_req.on_failure}'...")
                ApprovalManager.process_decision(executor, approval_req.node_id, approved=False, rejection_reason=reason)
                
        elif state.status == ExecutionStatus.COMPLETED:
            print("\n" + "=" * 80)
            print("  RUNBOOK EXECUTION COMPLETED SUCCESSFULLY")
            print("=" * 80)
            print("\nFinal Execution Timeline:")
            for idx, item in enumerate(state.history, start=1):
                status_symbol = "[SUCCESS]" if item.status == NodeStatus.SUCCESS else "[FAILED]" if item.status == NodeStatus.FAILED else "[PAUSED] "
                print(f"  {idx}. {status_symbol} Step: {item.node_id} | Tool: {item.tool_name} | Status: {item.status.value}")
                if item.output:
                    print(f"     Output: {json.dumps(item.output)}")
                if item.error:
                    print(f"     Error:  {item.error}")
            break
        elif state.status == ExecutionStatus.FAILED:
            print("\n[!] RUNBOOK EXECUTION FAILED OR TERMINATED WITH ERROR.")
            break

def main():
    parser = argparse.ArgumentParser(description="CLI Risk Gating Approval Interface")
    parser.add_argument("--scenario", choices=["malware", "credential"], default="malware", help="Prebuilt incident scenario")
    parser.add_argument("--auto-approve", action="store_true", help="Auto-approve high-risk steps")
    parser.add_argument("--auto-reject", action="store_true", help="Auto-reject high-risk steps")
    args = parser.parse_args()

    if args.scenario == "malware":
        payload = {
            "incident_id": "INC-CLI-MALWARE-01",
            "alert_name": "EDR Ransomware Detection Alert",
            "event_type": "malware_detected",
            "indicators": ["srv-db-01", "ransomware_payload.exe"]
        }
    else:
        payload = {
            "incident_id": "INC-CLI-CRED-02",
            "alert_name": "Multiple Failed Auth Attempts",
            "event_type": "failed_auth",
            "indicators": ["user_88", "192.168.1.100"]
        }

    run_interactive_incident(payload, auto_approve=args.auto_approve, auto_reject=args.auto_reject)

if __name__ == "__main__":
    main()
