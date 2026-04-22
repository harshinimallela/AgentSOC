"""
Triage Agent — Target Classification & Routing.
Uses centralised LLM provider (supports Groq, Gemini, Ollama, OpenAI).
"""
import asyncio, json, logging
from datetime import datetime
from typing import AsyncGenerator
from langchain_core.messages import HumanMessage, SystemMessage

# Import central provider — never touch OpenAI directly
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from llm_provider import get_llm

logger = logging.getLogger(__name__)

_SYSTEM = """You are a SOC Triage Analyst AI. Classify security scan targets rapidly.
Produce a routing plan for downstream agents. Return ONLY valid JSON — no markdown."""

_FALLBACK = {
    "target_type":"domain","sector":"Technology","threat_surface":"medium",
    "scan_depth":"standard","initial_risk":"medium",
    "likely_attack_vectors":["Web application exploitation","Credential brute-force"],
    "compliance_frameworks":["ISO27001","GDPR"],
    "routing_plan":{"engage_red":True,"engage_blue":True,"engage_containment":True,
                    "rationale":"Standard full assessment"},
    "triage_notes":"API unavailable — using safe defaults for routing."
}


async def run_triage_agent(target: str, scan_id: str, rag_context: list) -> AsyncGenerator[dict, None]:
    yield {"agent":"triage","step":"classifying","content":f"Classifying target: {target}",
           "status":"thinking","timestamp":datetime.utcnow().isoformat()}

    rag_info = ""
    if rag_context:
        rag_info = "\n\nRELATED PAST INCIDENTS:\n" + "\n".join(
            f"- {c.get('target')} | Risk:{c.get('risk')} | {c.get('summary','')[:100]}"
            for c in rag_context[:2])

    prompt = f"""Triage this target: {target}{rag_info}

Return EXACTLY this JSON (no extra text):
{{
  "target_type": "domain|ip|subdomain|cloud|internal",
  "sector": "Technology|Finance|Healthcare|Retail|Government|Education|Unknown",
  "threat_surface": "small|medium|large|enterprise",
  "scan_depth": "quick|standard|deep",
  "initial_risk": "low|medium|high|critical",
  "likely_attack_vectors": ["vector1","vector2"],
  "compliance_frameworks": ["GDPR","SOC2"],
  "routing_plan": {{"engage_red":true,"engage_blue":true,"engage_containment":true,"rationale":"reason"}},
  "triage_notes": "brief observation"
}}"""

    result = _FALLBACK.copy()
    try:
        llm  = get_llm()
        resp = await llm.ainvoke([SystemMessage(content=_SYSTEM), HumanMessage(content=prompt)])
        raw  = resp.content.strip().removeprefix("```json").removeprefix("```").removesuffix("```").strip()
        result = json.loads(raw)
    except Exception as e:
        logger.error(f"[Triage] LLM error: {e} — using fallback")
        result["triage_notes"] = f"LLM unavailable ({type(e).__name__}) — safe defaults applied."

    yield {"agent":"triage","step":"complete",
           "content":f"Triage → {result.get('target_type','?')} | Surface: {result.get('threat_surface','?')} | Risk: {result.get('initial_risk','?').upper()}",
           "status":"done","severity":result.get("initial_risk","medium"),
           "result":result,"timestamp":datetime.utcnow().isoformat()}
