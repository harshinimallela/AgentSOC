"""
Containment Agent — SOC runbook, firewall rules, isolation commands.
Uses centralised LLM provider with comprehensive hardcoded fallbacks.
"""
import asyncio, json, logging
from datetime import datetime
from typing import AsyncGenerator
from langchain_core.messages import HumanMessage, SystemMessage

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from llm_provider import get_llm

logger = logging.getLogger(__name__)

_SYSTEM = """You are an automated SOC containment system.
Generate REAL, EXECUTABLE commands — iptables, AWS CLI, systemctl.
Return ONLY valid JSON — no markdown, no prose."""


def _fallback_plan(red: dict, blue: dict) -> dict:
    ports  = [p.get("port") for p in red.get("open_ports",[]) if p.get("risk")=="high"]
    risk   = blue.get("overall_risk","medium")
    target = red.get("target","target")
    score  = blue.get("risk_score", red.get("attack_surface_score",50))

    steps = []
    if ports:
        steps.append({
            "step":1,"action":f"Block all high-risk exposed ports",
            "command":f"iptables -A INPUT -p tcp -m multiport --dports {','.join(str(p) for p in ports[:8])} -j DROP && iptables-save > /etc/iptables/rules.v4",
            "aws_equiv":f"aws ec2 revoke-security-group-ingress --group-id sg-XXXX --protocol tcp --port {ports[0]} --cidr 0.0.0.0/0",
            "azure_equiv":f"az network nsg rule delete --nsg-name MyNSG --resource-group RG --name AllowPort{ports[0]}",
            "priority":"P1","rationale":f"Ports {ports[:5]} are publicly accessible and represent immediate attack surface"
        })

    steps += [
        {"step":2,"action":"Enable all missing HTTP security headers",
         "command":"# Nginx: add_header X-Frame-Options DENY; add_header X-Content-Type-Options nosniff; add_header Strict-Transport-Security 'max-age=31536000'; add_header Content-Security-Policy \"default-src 'self'\"; nginx -t && systemctl reload nginx",
         "aws_equiv":"aws cloudfront create-response-headers-policy --response-headers-policy-config file://security-headers.json",
         "priority":"P1","rationale":"Missing headers allow XSS, clickjacking, and MIME sniffing attacks"},
        {"step":3,"action":"Apply OS security patches and CVE remediations",
         "command":"apt-get update && apt-get upgrade -y && apt-get dist-upgrade -y && reboot",
         "aws_equiv":"aws ssm send-command --document-name 'AWS-RunShellScript' --parameters '{\"commands\":[\"apt-get update && apt-get upgrade -y\"]}'",
         "priority":"P2","rationale":"Known CVEs with public exploits must be patched within 24 hours"},
        {"step":4,"action":"Enable audit logging and SIEM forwarding",
         "command":"auditctl -e 1 && systemctl enable auditd && systemctl start auditd",
         "aws_equiv":"aws cloudtrail create-trail --name security-trail --s3-bucket-name security-logs",
         "priority":"P2","rationale":"Enable forensic capability and real-time threat detection"},
    ]

    runbook = [
        {"step":1,"title":"Isolate and document scope","commands":[f"nmap -sV -p- {target}","ss -tlnp | grep LISTEN","ps aux | grep -E 'nc|ncat|socat'"],"verify":"All services and connections documented","time_estimate":"10 min","owner":"SOC L2"},
        {"step":2,"title":"Block high-risk network exposure","commands":[f"iptables -A INPUT -p tcp -m multiport --dports {','.join(str(p) for p in (ports or [8080]))} -j DROP","iptables-save > /etc/iptables/rules.v4",f"nmap -p {(ports or [8080])[0]} {target}  # verify filtered"],"verify":"Ports show as filtered in external scan","time_estimate":"5 min","owner":"Network Team"},
        {"step":3,"title":"Apply critical patches","commands":["apt-get update","apt-get upgrade -y","systemctl restart nginx apache2 2>/dev/null || true"],"verify":"CVE scanner shows no critical findings","time_estimate":"20 min","owner":"SysAdmin"},
        {"step":4,"title":"Harden web server configuration","commands":["# Nginx security headers","echo 'add_header X-Frame-Options DENY;' >> /etc/nginx/snippets/security.conf","nginx -t && systemctl reload nginx"],"verify":"securityheaders.com gives A rating","time_estimate":"10 min","owner":"DevOps"},
        {"step":5,"title":"Verify, document, and notify","commands":[f"nmap -sV {target}",f"curl -I https://{target}","echo 'Incident contained — $(date)' >> /var/log/incident.log"],"verify":"All containment steps verified","time_estimate":"10 min","owner":"SOC Lead"},
    ]

    return {
        "containment_steps": steps,
        "network_blocks": [{"type":"port","value":str(p),"reason":"High-risk service exposed","command":f"iptables -A INPUT -p tcp --dport {p} -j DROP","duration":"permanent"} for p in ports[:5]],
        "service_isolation": [{"service":"database","action":"bind localhost","command":"# Redis: echo 'bind 127.0.0.1' >> /etc/redis/redis.conf && systemctl restart redis","reason":"Prevent external database access"}],
        "runbook": runbook,
        "tools_required":["iptables","nmap","systemctl","aws-cli","curl","auditctl"],
        "priority":"P1" if risk in ("critical","high") else "P2",
        "escalation_required": risk in ("critical","high"),
        "escalation_reason":f"{'Critical' if risk=='critical' else 'High'} severity requires CISO notification within 1 hour per IR policy",
        "escalation_contacts":["CISO","Security Operations Lead","Infrastructure Manager"],
        "estimated_time":"45 minutes",
        "risk_after_containment":"medium" if risk=="critical" else "low",
    }


async def run_containment_agent(red_findings: dict, blue_analysis: dict, scan_id: str) -> AsyncGenerator[dict, None]:
    target  = red_findings.get("target","unknown")
    risk    = blue_analysis.get("overall_risk","medium")
    score   = blue_analysis.get("risk_score",50)
    threats = blue_analysis.get("detected_threats",[])
    ports   = red_findings.get("open_ports",[])
    vulns   = red_findings.get("vulnerabilities",[])

    yield {"agent":"containment","step":"start",
           "content":f"Containment initiated | Risk: {risk.upper()} | Score: {score}/100 | {len(threats)} threats",
           "status":"thinking","timestamp":datetime.utcnow().isoformat()}
    await asyncio.sleep(0.05)

    yield {"agent":"containment","step":"generating",
           "content":"Generating firewall rules, isolation commands, and SOC runbook…",
           "status":"thinking","timestamp":datetime.utcnow().isoformat()}

    plan = None
    try:
        prompt = f"""SOC containment plan for: {target}
Risk: {risk.upper()} ({score}/100)
High-risk ports: {json.dumps([p for p in ports if p.get("risk")=="high"][:6])}
Top CVEs: {json.dumps(vulns[:3])}
MITRE threats: {json.dumps([{{"id":t.get("technique_id"),"sev":t.get("severity")}} for t in threats[:4]])}

Return EXACTLY this JSON:
{{
  "containment_steps":[{{"step":1,"action":"text","command":"bash cmd","aws_equiv":"aws cli","priority":"P1","rationale":"why"}}],
  "network_blocks":[{{"type":"port","value":"6379","reason":"why","command":"iptables cmd","duration":"permanent"}}],
  "service_isolation":[{{"service":"redis","action":"bind localhost","command":"cmd","reason":"why"}}],
  "runbook":[{{"step":1,"title":"title","commands":["cmd1","cmd2"],"verify":"verification","time_estimate":"5 min","owner":"SOC"}}],
  "tools_required":["tool1"],
  "priority":"P1",
  "escalation_required":true,
  "escalation_reason":"why",
  "escalation_contacts":["CISO"],
  "estimated_time":"45 minutes",
  "risk_after_containment":"medium"
}}
Generate at least 4 containment steps and a 5-step runbook with real bash commands."""

        llm  = get_llm()
        resp = await llm.ainvoke([SystemMessage(content=_SYSTEM), HumanMessage(content=prompt)])
        raw  = resp.content.strip().removeprefix("```json").removeprefix("```").removesuffix("```").strip()
        plan = json.loads(raw)
    except Exception as e:
        logger.error(f"[Containment] LLM error: {e} — using fallback runbook")
        plan = None

    if not plan or not plan.get("containment_steps"):
        plan = _fallback_plan(red_findings, blue_analysis)

    steps = len(plan.get("containment_steps",[]))
    rb    = len(plan.get("runbook",[]))

    yield {"agent":"containment","step":"rules_ready",
           "content":f"{steps} containment actions | {rb}-step SOC runbook | {'LLM-generated' if plan else 'fallback template'}",
           "status":"done","severity":"medium","timestamp":datetime.utcnow().isoformat()}

    yield {"agent":"containment","step":"complete",
           "content":f"Containment ready | Priority: {plan.get('priority','P2')} | Est: {plan.get('estimated_time','?')} | Escalation: {'required' if plan.get('escalation_required') else 'not required'}",
           "status":"done","severity":"low","plan":plan,
           "timestamp":datetime.utcnow().isoformat()}
