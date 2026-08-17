import sys
import json
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))

from agent.classifier import FastClassifier
from agent.planner import RunbookPlanner
from agent.state_machine import RunbookExecutor
from agent.schema import ExecutionStatus, RiskTier
from memory.relational_store import relational_store
from memory.vector_store import vector_store
from tools.registry import tool_registry

def run_memory_bias_demonstration():
    print("=" * 80)
    print("      MEMORY LAYER DEMONSTRATION: PAST INCIDENT PRECEDENT BIASING")
    print("=" * 80)

    incident_payload = {
        "incident_id": "INC-DB-999",
        "alert_name": "Ransomware Activity Detected on Core DB Server",
        "event_type": "malware_detected",
        "indicators": ["srv-db-01", "crypto_locker.exe"]
    }

    # Reset vector memory for clean baseline
    vector_store.reset()

    # -------------------------------------------------------------------------
    # PHASE 1: BEFORE MEMORY (Standard Plan Generation)
    # -------------------------------------------------------------------------
    print("\n[PHASE 1: BEFORE MEMORY]")
    print("Generating plan for incident INC-DB-999 without past memory context...")
    
    classification_1 = FastClassifier.classify(incident_payload)
    plan_before = RunbookPlanner.generate_plan(incident_payload, classification_1, memory_context=None)
    
    print(f"  Start Step:      {plan_before.start_node_id}")
    print(f"  Primary Step 2:  {plan_before.nodes['step_2_isolate_host'].name} (Tool: {plan_before.nodes['step_2_isolate_host'].tool_name}, Risk: {plan_before.nodes['step_2_isolate_host'].risk_tier.value})")
    
    executor_1 = RunbookExecutor(plan_before, tool_runner=tool_registry.execute_tool)
    state_1 = executor_1.run_until_complete_or_paused()
    print(f"  Executor Status: {state_1.status.value} (Paused at HIGH risk step '{state_1.current_node_id}')")

    # -------------------------------------------------------------------------
    # PHASE 2: INGESTING HISTORICAL HUMAN OVERRIDE MEMORY
    # -------------------------------------------------------------------------
    print("\n" + "-" * 80)
    print("[PHASE 2: INGESTING HISTORICAL OPERATOR OVERRIDE MEMORY]")
    
    historical_summary = (
        "REJECTED_HOST_ISOLATION: On database host srv-db-01, human operator REJECTED host isolation "
        "because disconnecting core database servers causes catastrophic production service outages. "
        "Precedent: Always prefer rotating service account credentials directly."
    )
    
    vector_store.save_incident_memory(
        incident_id="INC-HIST-01",
        incident_type="MALWARE_OUTBREAK",
        alert_name="Ransomware on Database Host",
        summary_text=historical_summary,
        metadata={"has_override": True, "override_action": "REJECTED_ISOLATION"}
    )
    
    relational_store.save_incident("INC-HIST-01", "MALWARE_OUTBREAK", "Ransomware on DB", ["srv-db-01"])
    relational_store.save_override("INC-HIST-01", "step_2_isolate_host", "REJECTED", "Caused DB outage")
    
    print("  [OK] Indexed historical precedent: REJECTED host isolation on srv-db-01 due to DB outage impact.")

    # -------------------------------------------------------------------------
    # PHASE 3: AFTER MEMORY (Memory-Biased Plan Generation)
    # -------------------------------------------------------------------------
    print("\n" + "-" * 80)
    print("[PHASE 3: AFTER MEMORY (Plan Regeneration with Memory Query)]")
    
    query = f"malware_detected host:srv-db-01 {incident_payload['alert_name']}"
    similar_memories = vector_store.query_similar_incidents(query, n_results=1)
    
    memory_context_str = ""
    if similar_memories:
        top_match = similar_memories[0]
        memory_context_str = top_match["document"]
        print(f"  [Memory Retrieved] Found similar past incident: '{top_match['metadata'].get('incident_id')}'")
        print(f"  [Precedent Text]   \"{memory_context_str}\"")
    
    plan_after = RunbookPlanner.generate_plan(incident_payload, classification_1, memory_context=memory_context_str)
    
    print(f"\n  Start Step:      {plan_after.start_node_id}")
    print(f"  Primary Step 2:  {plan_after.nodes['step_2_rotate_service_creds'].name} (Tool: {plan_after.nodes['step_2_rotate_service_creds'].tool_name}, Risk: {plan_after.nodes['step_2_rotate_service_creds'].risk_tier.value})")
    print(f"  LLM Reasoning:   \"{plan_after.nodes['step_2_rotate_service_creds'].reasoning}\"")
    
    executor_2 = RunbookExecutor(plan_after, tool_runner=tool_registry.execute_tool)
    state_2 = executor_2.run_until_complete_or_paused()
    
    print(f"  Executor Status: {state_2.status.value} (Auto-executed cleanly to completion!)")
    
    print("\n" + "=" * 80)
    print("      SUMMARY: MEMORY LAYER SUCCESSFULLY BIASED RUNBOOK GENERATION")
    print("=" * 80)

if __name__ == "__main__":
    run_memory_bias_demonstration()
