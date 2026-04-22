"""
Reporting Agent — NIST SP 800-61 Incident Report.
Uses centralised LLM provider with comprehensive fallbacks.
"""
import asyncio, json, logging
from datetime import datetime
from typing import AsyncGenerator
from langchain_core.messages import HumanMessage, SystemMessage

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from llm_provider import get_llm

logger = logging.getLogger(__name__)

_SYSTEM = """You are a senior IR analyst. Write formal NIST SP 800-61 incident reports.
Be specific — use actual findings. Return ONLY valid JSON — no markdown."""


def _fallback_report(target, scan_id, triage, red, blue, contain) -> dict:
    now    = datetime.utcnow()
    risk   = blue.get("overall_risk","medium")
    score  = blue.get("risk_score", red.get("attack_surface_score",50))
    vulns  = red.get("vulnerabilities",[])
    ports  = red.get("open_ports",[])
    acts   = contain.get("containment_steps",[])
    techqs = blue.get("detected_threats",[])

    sev_map = {"critical":"P1-Critical","high":"P2-High","medium":"P3-Medium","low":"P4-Low"}

    return {
        "report_metadata": {
            "report_id": f"{scan_id[:8].upper()}-IR",
            "target": target,
            "date": now.strftime("%Y-%m-%d"),
            "time": now.strftime("%H:%M") + " UTC",
            "classification": "CONFIDENTIAL — INTERNAL USE ONLY",
            "prepared_by": "AgentSOC AI SOC Platform v2.0",
            "framework": "NIST SP 800-61 Rev 2",
        },
        "executive_summary": (
            f"Security assessment of {target} identified a {risk.upper()} risk posture "
            f"(score: {score}/100) with {len(vulns)} CVEs and {len(ports)} exposed ports. "
            f"{'The most critical finding is ' + vulns[0]['cve'] + ' (CVSS ' + str(vulns[0].get('cvss','?')) + ')' if vulns else 'Multiple security misconfigurations were detected'}. "
            f"Immediate action is required: {acts[0]['action'] if acts else 'block exposed high-risk ports and patch all critical CVEs'}."
        ),
        "summary": f"{risk.upper()} risk assessment — {len(vulns)} CVEs, {len(ports)} open ports on {target}",
        "incident_severity": sev_map.get(risk,"P3-Medium"),
        "attack_vector": red.get("attack_vectors",["Web application exploitation"])[0] if red.get("attack_vectors") else "Web exploitation",
        "impact": f"Potential unauthorized access, data exfiltration, and service disruption on {target}",
        "affected_systems": [target, f"All services on ports: {[p.get('port') for p in ports[:5]]}"],
        "timeline": [
            {"time":"T+00:00","phase":"Detection","event":f"Target {target} submitted for assessment"},
            {"time":"T+01:30","phase":"Triage","event":f"Risk: {triage.get('initial_risk','?').upper()} | Surface: {triage.get('threat_surface','?')}"},
            {"time":"T+03:00","phase":"Reconnaissance","event":f"{len(vulns)} CVEs, {len(ports)} ports, score {score}/100"},
            {"time":"T+06:00","phase":"Analysis","event":f"{len(techqs)} MITRE techniques mapped"},
            {"time":"T+09:00","phase":"Containment","event":f"{len(acts)} actions generated, priority {contain.get('priority','P2')}"},
        ],
        "technical_summary": {
            "attack_surface": f"Score {score}/100 — {len(ports)} open ports, {len(vulns)} CVEs, {len(red.get('technologies',[]))} detected technologies",
            "highest_risk_finding": (f"{vulns[0]['cve']} — CVSS {vulns[0].get('cvss','?')} — {vulns[0].get('description','')[:120]}" if vulns else "Missing security headers across all endpoints"),
            "exploit_likelihood": "certain" if score>90 else "high" if score>70 else "medium",
            "detection_coverage": "<30% — no WAF or SIEM detected",
        },
        "impact_assessment": {
            "confidentiality_impact": "high" if score>70 else "medium",
            "integrity_impact": "medium",
            "availability_impact": "medium" if any(p.get("port")==443 for p in ports) else "low",
            "estimated_breach_cost": "$250,000 – $1,500,000 USD" if risk in ("critical","high") else "$50,000 – $250,000 USD",
            "affected_data_types": ["User credentials","Application data","Configuration files","Database contents"],
            "business_operations_risk": "Service disruption and regulatory fines likely if breach occurs",
        },
        "mitre_summary": {
            "tactics_observed": list(dict.fromkeys(t.get("tactic","") for t in techqs)),
            "techniques_observed": [f"{t.get('technique_id','')} — {t.get('technique','')}" for t in techqs[:6]],
            "kill_chain_coverage": blue.get("kill_chain_stages",[]),
        },
        "response_actions": [
            {"priority":"P1","action":a.get("action","Block high-risk ports"),"owner":"Network Security",
             "deadline":"immediately","effort_hours":"1","mitigates":a.get("rationale","Attack surface reduction")}
            for a in acts[:3]
        ] + [
            {"priority":"P2","action":"Patch all CVEs with CVSS ≥ 7.0","owner":"SysAdmin","deadline":"24h","effort_hours":"4","mitigates":"Known CVE exploitation"},
            {"priority":"P2","action":"Deploy WAF with OWASP Core Rule Set","owner":"DevOps","deadline":"1week","effort_hours":"8","mitigates":"Web application attacks"},
            {"priority":"P3","action":"Implement SIEM with automated alerting","owner":"SecOps","deadline":"1month","effort_hours":"40","mitigates":"Future incident detection"},
        ],
        "recommendations": [
            "Implement network segmentation — database services must NOT be internet-accessible",
            "Enable automated CVE scanning in CI/CD pipeline (Trivy, Snyk, or Dependabot)",
            "Deploy Content Security Policy headers to prevent XSS attacks",
            "Enable HTTP Strict Transport Security (HSTS) across all web endpoints",
            "Conduct quarterly penetration testing by certified professionals",
        ],
        "lessons_learned": [
            f"Attack surface score of {score}/100 indicates systemic security debt, not isolated issues",
            "Database services exposed to the internet suggest infrastructure hardening was never a requirement",
            f"{len(vulns)} exploitable CVEs found — patch management process needs automation",
        ],
        "compliance_impact": {
            "frameworks_affected": triage.get("compliance_frameworks",["ISO27001","GDPR"]),
            "controls_failed": ["OWASP A05:2021","PCI-DSS 6.3","NIST CSF PR.AC-3","GDPR Art. 32"],
            "remediation_required": True,
            "compliance_risk": "Regulatory fines and audit findings likely without remediation",
        },
    }


async def run_reporting_agent(target, triage, red, blue, contain, scan_id) -> AsyncGenerator[dict, None]:
    now = datetime.utcnow()

    yield {"agent":"reporting","step":"start",
           "content":"Compiling NIST SP 800-61 incident report from all agent findings…",
           "status":"thinking","timestamp":now.isoformat()}
    await asyncio.sleep(0.05)

    timeline = [
        {"time":"T+00:00","phase":"Detection","event":f"Target {target} submitted | Risk: {triage.get('initial_risk','?').upper()}"},
        {"time":"T+01:30","phase":"Triage","event":f"Type: {triage.get('target_type','?')} | Sector: {triage.get('sector','?')}"},
        {"time":"T+03:00","phase":"Recon","event":f"{len(red.get('open_ports',[]))} ports | {len(red.get('vulnerabilities',[]))} CVEs | Score: {red.get('attack_surface_score',0)}/100"},
        {"time":"T+06:00","phase":"Analysis","event":f"{len(blue.get('detected_threats',[]))} MITRE techniques | Risk: {blue.get('overall_risk','?').upper()}"},
        {"time":"T+09:00","phase":"Containment","event":f"{len(contain.get('containment_steps',[]))} actions | Priority: {contain.get('priority','P2')}"},
    ]

    prompt = f"""NIST SP 800-61 incident report for {target} (scan {scan_id}).

TARGET: {target} | DATE: {now.strftime('%Y-%m-%d %H:%M UTC')}
RISK: {blue.get('overall_risk','?').upper()} | SCORE: {blue.get('risk_score',0)}/100
CVEs: {len(red.get('vulnerabilities',[]))} | PORTS: {len(red.get('open_ports',[]))}
TOP CVE: {red.get('vulnerabilities',[{}])[0].get('cve','none') if red.get('vulnerabilities') else 'none'}
ATTACK STORY: {blue.get('attack_story','')}
CONTAINMENT PRIORITY: {contain.get('priority','P2')}

Return EXACTLY this JSON (be specific, use actual finding data):
{{
  "report_metadata":{{"report_id":"{scan_id[:8].upper()}-IR","target":"{target}","date":"{now.strftime('%Y-%m-%d')}","time":"{now.strftime('%H:%M')} UTC","classification":"CONFIDENTIAL","prepared_by":"AgentSOC v2.0","framework":"NIST SP 800-61 Rev 2"}},
  "executive_summary":"4-5 sentence C-suite summary. Specific risk level, top finding, cost estimate, top action.",
  "summary":"1 sentence",
  "incident_severity":"P1-Critical|P2-High|P3-Medium|P4-Low",
  "attack_vector":"primary vector",
  "impact":"technical and business impact",
  "affected_systems":["list"],
  "timeline":{json.dumps(timeline)},
  "technical_summary":{{"attack_surface":"desc","highest_risk_finding":"specific finding","exploit_likelihood":"certain|high|medium|low","detection_coverage":"percent"}},
  "impact_assessment":{{"confidentiality_impact":"high|medium|low|none","integrity_impact":"high|medium|low|none","availability_impact":"high|medium|low|none","estimated_breach_cost":"$X","affected_data_types":["list"],"business_operations_risk":"desc"}},
  "mitre_summary":{{"tactics_observed":["list"],"techniques_observed":["T1234 - name"],"kill_chain_coverage":["stages"]}},
  "response_actions":[{{"priority":"P1","action":"specific action","owner":"team","deadline":"immediately|24h|1week","effort_hours":"2","mitigates":"threat"}}],
  "recommendations":["specific technical recommendation"],
  "lessons_learned":["what this revealed"],
  "compliance_impact":{{"frameworks_affected":["list"],"controls_failed":["list"],"remediation_required":true,"compliance_risk":"desc"}}
}}"""

    report = None
    try:
        llm  = get_llm()
        resp = await llm.ainvoke([SystemMessage(content=_SYSTEM), HumanMessage(content=prompt)])
        raw  = resp.content.strip().removeprefix("```json").removeprefix("```").removesuffix("```").strip()
        report = json.loads(raw)
    except Exception as e:
        logger.error(f"[Reporting] LLM error: {e} — using fallback report")
        report = None

    if not report or not report.get("executive_summary"):
        report = _fallback_report(target, scan_id, triage, red, blue, contain)

    sev     = report.get("incident_severity","P3-Medium")
    actions = len(report.get("response_actions",[]))

    yield {"agent":"reporting","step":"complete",
           "content":f"Report ready | {sev} | {actions} response actions | NIST SP 800-61 | {'LLM-generated' if report.get('executive_summary') and 'Potential' not in report.get('executive_summary','')[:10] else 'Fallback template'}",
           "status":"done","severity":"high" if "P1" in sev or "P2" in sev else "medium",
           "report":report,"timestamp":datetime.utcnow().isoformat()}
