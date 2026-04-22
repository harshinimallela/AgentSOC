"""
Blue Team Agent — MITRE ATT&CK mapping, risk scoring, Sigma rules, mitigations.
Uses centralised LLM provider (Groq / Gemini / Ollama / OpenAI).
Always produces valid output via hardcoded fallbacks when LLM is unavailable.
"""
import asyncio, json, logging
from datetime import datetime
from typing import AsyncGenerator
from langchain_core.messages import HumanMessage, SystemMessage

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from llm_provider import get_llm

logger = logging.getLogger(__name__)

_SYSTEM = """You are an elite SOC threat hunter expert in MITRE ATT&CK v14.
Map findings to specific techniques. Think like a real attacker chaining these.
Return ONLY valid JSON — no markdown fences, no prose."""

# ── Fallback data (used when LLM is unavailable) ──────────────────────────────
def _make_fallback(red: dict) -> dict:
    vulns = red.get("vulnerabilities", [])
    ports = red.get("open_ports", [])
    score = red.get("attack_surface_score", 50)

    threats = [
        {"technique_id":"T1595","technique":"Active Scanning","tactic":"Reconnaissance",
         "tactic_id":"TA0043","severity":"high","confidence":90,
         "explanation":"Target exposes services detectable via port/version scanning.",
         "impact":"Attacker builds accurate picture of attack surface.","detection":"Monitor for port scan patterns in firewall logs"},
        {"technique_id":"T1190","technique":"Exploit Public-Facing Application","tactic":"Initial Access",
         "tactic_id":"TA0001","severity":"critical" if score>70 else "high","confidence":80,
         "explanation":f"{'CVE exploitation possible via ' + vulns[0]['cve'] if vulns else 'Exposed services may have unpatched vulnerabilities.'}",
         "impact":"Unauthorized access to internal systems and data.","detection":"WAF alerts, HTTP 500 errors, unexpected payload patterns"},
        {"technique_id":"T1562.007","technique":"Disable or Modify Cloud Firewall","tactic":"Defense Evasion",
         "tactic_id":"TA0005","severity":"medium","confidence":70,
         "explanation":"Missing security headers allow client-side attacks to go undetected.",
         "impact":"XSS, clickjacking, and MIME sniffing attacks succeed silently.","detection":"CSP violation reports, browser security events"},
    ]
    if any(p.get("port") in {3306,5432,6379,27017,9200} for p in ports):
        threats.append({
            "technique_id":"T1190","technique":"Exploit Public-Facing Database","tactic":"Initial Access",
            "tactic_id":"TA0001","severity":"critical","confidence":95,
            "explanation":"Database service exposed to internet without authentication layer.",
            "impact":"Complete data breach and ransomware deployment risk.","detection":"Monitor database connection logs for external IPs"
        })

    return {
        "risk_level": "critical" if score>75 else "high" if score>50 else "medium",
        "risk_score": min(score, 100),
        "detected_threats": threats,
        "mitigations": {
            "quick_wins": [
                "iptables -A INPUT -p tcp -m multiport --dports 3306,5432,6379,27017 -j DROP",
                "Add Nginx security headers: add_header X-Frame-Options DENY; add_header X-Content-Type-Options nosniff;",
                "Rotate all credentials exposed on internet-facing services immediately",
            ],
            "short_term": [
                "Deploy WAF (ModSecurity or Cloudflare) with OWASP Core Rule Set",
                "Patch all CVEs with CVSS ≥ 7.0 within 24 hours",
                "Enable MFA on all administrative and SSH access",
                "Move all database ports behind VPN/bastion host",
            ],
            "long_term": [
                "Implement zero-trust network architecture with micro-segmentation",
                "Deploy SIEM (ELK/Splunk) with automated threat correlation rules",
                "Conduct quarterly penetration testing and red team exercises",
                "Achieve SOC2 Type II compliance certification",
            ],
            "compliance_gaps": [
                "OWASP A05:2021 Security Misconfiguration — missing HTTP headers",
                "PCI-DSS Requirement 6.3 — unpatched critical vulnerabilities",
                "NIST CSF PR.AC — insufficient access control on network services",
            ]
        },
        "sigma_rules": [
            'title: Suspicious Port Scan Activity\nstatus: experimental\nlogsource:\n  category: firewall\ndetection:\n  selection:\n    dst_port|contains:\n      - 6379\n      - 27017\n      - 9200\n  condition: selection\nlevel: high',
        ],
        "attack_story": f"An attacker targeting {red.get('target','this host')} would first enumerate open ports to identify the attack surface, then exploit {'CVE ' + vulns[0]['cve'] if vulns else 'known vulnerabilities'} to gain initial access, before pivoting to exposed database services for data exfiltration.",
        "kill_chain_stages": ["Reconnaissance","Initial Access","Discovery","Lateral Movement","Exfiltration"],
        "overall_risk": "critical" if score>75 else "high" if score>50 else "medium",
        "dwell_time_estimate": "3-7 days undetected",
    }


def _score(threats: list, base: int) -> int:
    w = {"critical":40,"high":25,"medium":10,"low":3}
    return min(max(sum(w.get(t.get("severity","low"),3) for t in threats), base//2), 100)


async def run_blue_agent(red_findings: dict, scan_id: str, rag_context: list) -> AsyncGenerator[dict, None]:
    target = red_findings.get("target","unknown")
    vulns  = red_findings.get("vulnerabilities",[])
    ports  = red_findings.get("open_ports",[])
    techs  = red_findings.get("technologies",[])
    base   = red_findings.get("attack_surface_score",0)
    vecs   = red_findings.get("attack_vectors",[])

    yield {"agent":"blue","step":"start",
           "content":f"Blue team engaged: {len(vulns)} CVEs | {len(ports)} ports | {len(techs)} technologies",
           "status":"thinking","timestamp":datetime.utcnow().isoformat()}
    await asyncio.sleep(0.05)

    # ── Phase 1: MITRE Mapping ─────────────────────────────────────────────────
    mitre_prompt = f"""Analyse these red team findings for target: {target}

OPEN PORTS: {json.dumps(ports[:10])}
TECHNOLOGIES: {json.dumps(techs)}
CVEs: {json.dumps(vulns[:5], indent=2)}
MISSING HEADERS: {json.dumps(red_findings.get('missing_headers',[])[:6])}
ATTACK VECTORS: {json.dumps(vecs)}
ATTACK SURFACE SCORE: {base}/100

Return EXACTLY this JSON structure (5+ threats minimum):
{{
  "detected_threats": [
    {{
      "technique_id": "T1190",
      "technique": "Exploit Public-Facing Application",
      "tactic": "Initial Access",
      "tactic_id": "TA0001",
      "severity": "critical|high|medium|low",
      "confidence": 88,
      "explanation": "technical explanation",
      "impact": "business impact",
      "detection": "SIEM/log detection hint"
    }}
  ],
  "attack_story": "2-3 sentence kill chain narrative",
  "kill_chain_stages": ["Reconnaissance","Initial Access","Execution"],
  "overall_risk": "critical|high|medium|low",
  "dwell_time_estimate": "X-Y days"
}}"""

    data = None
    try:
        llm  = get_llm()
        resp = await llm.ainvoke([SystemMessage(content=_SYSTEM), HumanMessage(content=mitre_prompt)])
        raw  = resp.content.strip().removeprefix("```json").removeprefix("```").removesuffix("```").strip()
        data = json.loads(raw)
    except Exception as e:
        logger.error(f"[Blue] MITRE LLM error: {e} — using fallback")
        data = None

    fallback = _make_fallback(red_findings)
    threats  = data.get("detected_threats", fallback["detected_threats"]) if data else fallback["detected_threats"]
    story    = data.get("attack_story", fallback["attack_story"]) if data else fallback["attack_story"]
    stages   = data.get("kill_chain_stages", fallback["kill_chain_stages"]) if data else fallback["kill_chain_stages"]
    risk     = data.get("overall_risk", fallback["overall_risk"]) if data else fallback["overall_risk"]
    dwell    = data.get("dwell_time_estimate", fallback["dwell_time_estimate"]) if data else fallback["dwell_time_estimate"]

    blended = _score(threats, base)
    level   = "critical" if blended>75 else "high" if blended>50 else "medium" if blended>25 else "low"

    yield {"agent":"blue","step":"mitre_mapping",
           "content":f"{len(threats)} MITRE techniques mapped | Tactics: {', '.join(dict.fromkeys(t.get('tactic','') for t in threats[:4]))} | {'LLM analysis' if data else '⚠ Fallback data (LLM unavailable)'}",
           "status":"done","severity":risk,"timestamp":datetime.utcnow().isoformat()}
    await asyncio.sleep(0.05)

    yield {"agent":"blue","step":"risk_score",
           "content":f"Threat Score: {blended}/100 — {level.upper()}",
           "status":"done","severity":level,"timestamp":datetime.utcnow().isoformat()}
    await asyncio.sleep(0.05)

    # ── Phase 2: Mitigations ───────────────────────────────────────────────────
    mitig = fallback["mitigations"]  # start with fallback
    try:
        llm  = get_llm()
        mp   = f"""Mitigations for these threats against {target}:
{json.dumps(threats[:3], indent=2)}
Risk: {level} | Score: {blended}/100

Return EXACTLY:
{{"quick_wins":["cmd or action"],"short_term":["1-week actions"],"long_term":["strategic"],"compliance_gaps":["control failures"]}}"""
        mr   = await llm.ainvoke([HumanMessage(content=mp)])
        raw2 = mr.content.strip().removeprefix("```json").removeprefix("```").removesuffix("```").strip()
        mitig = json.loads(raw2)
    except Exception as e:
        logger.warning(f"[Blue] Mitigation LLM error: {e} — using fallback")

    total = sum(len(v) for v in mitig.values() if isinstance(v, list))
    yield {"agent":"blue","step":"mitigations",
           "content":f"{total} mitigation actions generated across quick/short/long-term",
           "status":"done","severity":"low","timestamp":datetime.utcnow().isoformat()}
    await asyncio.sleep(0.05)

    # ── Phase 3: Sigma Rules ───────────────────────────────────────────────────
    sigma = fallback["sigma_rules"]
    try:
        llm  = get_llm()
        sr   = await llm.ainvoke([HumanMessage(content=f"""Generate 2 Sigma YAML detection rules for:
{json.dumps(threats[:2])}
Return: {{"rules":["yaml1","yaml2"]}}""")])
        raw3 = sr.content.strip().removeprefix("```json").removeprefix("```").removesuffix("```").strip()
        sigma = json.loads(raw3).get("rules", sigma)
    except Exception as e:
        logger.warning(f"[Blue] Sigma LLM error: {e} — using fallback rule")

    yield {"agent":"blue","step":"sigma_rules",
           "content":f"{len(sigma)} Sigma detection rule(s) generated",
           "status":"done","severity":"low","timestamp":datetime.utcnow().isoformat()}

    # ── Final output ───────────────────────────────────────────────────────────
    analysis = {
        "risk_level": level,"risk_score": blended,
        "detected_threats": threats,"mitigations": mitig,
        "sigma_rules": sigma,"attack_story": story,
        "kill_chain_stages": stages,"overall_risk": level,
        "dwell_time_estimate": dwell,
    }

    yield {"agent":"blue","step":"complete",
           "content":f"Blue done | Score:{blended}/100 | {level.upper()} | {len(threats)} techniques | {total} mitigations",
           "status":"done","severity":level,"analysis":analysis,
           "timestamp":datetime.utcnow().isoformat()}
