"""
AgentSOC Orchestrator — Sequential Multi-Agent Workflow.

Pipeline: Triage → Red → Blue → Containment → Reporting → Memory
Each agent is an async generator; events are yielded exactly once.
"""

import logging
from datetime import datetime
from typing import AsyncGenerator

from agents.triage_agent     import run_triage_agent
from agents.red_agent        import run_red_agent
from agents.blue_agent       import run_blue_agent
from agents.containment_agent import run_containment_agent
from agents.reporting_agent  import run_reporting_agent
from rag.engine              import RAGEngine

logger = logging.getLogger(__name__)


def _sys(step: str, content: str, status: str = "running", severity: str = "low", **kw) -> dict:
    return {"agent": "orchestrator", "step": step, "content": content,
            "status": status, "severity": severity,
            "timestamp": datetime.utcnow().isoformat(), **kw}


async def orchestrate(target: str, scan_id: str) -> AsyncGenerator[dict, None]:
    rag = RAGEngine()

    # ── Memory lookup ─────────────────────────────────────────────────────────
    yield _sys("rag_lookup", f"Checking incident memory for prior assessments of {target}", "thinking")
    rag_context = []
    try:
        rag_context = await rag.retrieve_similar(target)
        yield _sys("rag_result", f"{len(rag_context)} related incident(s) found in memory", "done")
    except Exception as e:
        yield _sys("rag_error", f"Memory lookup failed: {e}", "error")

    # ── Triage ────────────────────────────────────────────────────────────────
    triage = {}
    try:
        async for evt in run_triage_agent(target, scan_id, rag_context):
            yield evt
            if evt.get("status") == "done" and evt.get("result"):
                triage = evt["result"]
    except Exception as e:
        logger.error(f"Triage error: {e}")
        yield {"agent":"triage","step":"error","content":str(e),"status":"error","severity":"high","timestamp":datetime.utcnow().isoformat()}
        triage = {"target_type":"domain","initial_risk":"medium","sector":"Unknown","threat_surface":"medium","compliance_frameworks":[]}

    # ── Red Team ──────────────────────────────────────────────────────────────
    red_findings = {}
    try:
        async for evt in run_red_agent(target, scan_id, rag_context):
            yield evt
            if evt.get("status") == "done" and evt.get("result"):
                red_findings = evt["result"]
    except Exception as e:
        logger.error(f"Red agent error: {e}")
        yield {"agent":"red","step":"error","content":str(e),"status":"error","severity":"high","timestamp":datetime.utcnow().isoformat()}
        red_findings = {"target":target,"open_ports":[],"technologies":[],"vulnerabilities":[],"attack_surface_score":0,"attack_vectors":[]}

    # ── Blue Team ─────────────────────────────────────────────────────────────
    blue_analysis = {}
    try:
        async for evt in run_blue_agent(red_findings, scan_id, rag_context):
            yield evt
            if evt.get("status") == "done" and evt.get("analysis"):
                blue_analysis = evt["analysis"]
    except Exception as e:
        logger.error(f"Blue agent error: {e}")
        yield {"agent":"blue","step":"error","content":str(e),"status":"error","severity":"high","timestamp":datetime.utcnow().isoformat()}
        blue_analysis = {"risk_level":"medium","risk_score":50,"detected_threats":[],"mitigations":{},"overall_risk":"medium"}

    # ── Containment ───────────────────────────────────────────────────────────
    containment_plan = {}
    try:
        async for evt in run_containment_agent(red_findings, blue_analysis, scan_id):
            yield evt
            if evt.get("status") == "done" and evt.get("plan"):
                containment_plan = evt["plan"]
    except Exception as e:
        logger.error(f"Containment error: {e}")
        yield {"agent":"containment","step":"error","content":str(e),"status":"error","severity":"high","timestamp":datetime.utcnow().isoformat()}
        containment_plan = {"containment_steps":[],"runbook":[],"priority":"P3","escalation_required":False}

    # ── Reporting ─────────────────────────────────────────────────────────────
    incident_report = {}
    try:
        async for evt in run_reporting_agent(target, triage, red_findings, blue_analysis, containment_plan, scan_id):
            yield evt
            if evt.get("status") == "done" and evt.get("report"):
                incident_report = evt["report"]
    except Exception as e:
        logger.error(f"Reporting error: {e}")
        yield {"agent":"reporting","step":"error","content":str(e),"status":"error","severity":"high","timestamp":datetime.utcnow().isoformat()}

    # ── Store to memory ───────────────────────────────────────────────────────
    try:
        await rag.store_incident(scan_id, target, red_findings, blue_analysis, incident_report)
        yield _sys("memory_saved", "Incident stored in memory for future correlation", "done")
    except Exception as e:
        yield _sys("memory_error", f"Memory storage failed: {e}", "error")

    # ── Final summary ─────────────────────────────────────────────────────────
    threat_score = blue_analysis.get("risk_score", red_findings.get("attack_surface_score", 0))
    overall_risk = blue_analysis.get("overall_risk", "unknown")

    yield {
        "agent": "orchestrator", "step": "complete", "status": "done",
        "severity": overall_risk, "timestamp": datetime.utcnow().isoformat(),
        "content": f"Assessment complete | {target} | Score: {threat_score}/100 | Risk: {overall_risk.upper()}",
        "final": {
            "scan_id": scan_id, "target": target,
            "triage": triage,
            "red_findings": red_findings,
            "blue_analysis": blue_analysis,
            "containment_plan": containment_plan,
            "incident_report": incident_report,
            "threat_score": threat_score,
            "overall_risk": overall_risk,
        },
    }
