"""
MITRE ATT&CK tools — queries the MITRE ATT&CK STIX API.
Used by the Blue Agent for technique lookups.
"""
import requests
import json
from langchain_core.tools import tool

MITRE_API = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
_mitre_cache = None


def _load_mitre():
    global _mitre_cache
    if _mitre_cache is None:
        try:
            resp = requests.get(MITRE_API, timeout=15)
            data = resp.json()
            _mitre_cache = data.get("objects", [])
        except Exception:
            _mitre_cache = []
    return _mitre_cache


@tool
def lookup_mitre_technique(technique_id: str) -> str:
    """
    Look up a MITRE ATT&CK technique by ID (e.g. T1190).
    Returns the technique name, description, and associated mitigations.
    """
    try:
        objects = _load_mitre()
        technique_id_clean = technique_id.upper().replace(".", "/")

        for obj in objects:
            if obj.get("type") == "attack-pattern":
                external_refs = obj.get("external_references", [])
                for ref in external_refs:
                    if ref.get("source_name") == "mitre-attack":
                        if ref.get("external_id", "").upper() == technique_id.upper():
                            return json.dumps({
                                "id": technique_id,
                                "name": obj.get("name", ""),
                                "description": obj.get("description", "")[:500],
                                "platforms": obj.get("x_mitre_platforms", []),
                                "data_sources": obj.get("x_mitre_data_sources", []),
                                "kill_chain_phases": [p.get("phase_name") for p in obj.get("kill_chain_phases", [])],
                                "detection": obj.get("x_mitre_detection", "")[:300],
                            })

        return json.dumps({"error": f"Technique {technique_id} not found", "id": technique_id})
    except Exception as e:
        return json.dumps({"error": str(e), "id": technique_id})


@tool
def get_mitre_tactics() -> str:
    """Returns all 14 MITRE ATT&CK tactics with IDs and descriptions."""
    tactics = [
        {"id": "TA0043", "name": "Reconnaissance", "description": "Gather info to plan future operations"},
        {"id": "TA0042", "name": "Resource Development", "description": "Establish resources to support operations"},
        {"id": "TA0001", "name": "Initial Access", "description": "Techniques to gain foothold in network"},
        {"id": "TA0002", "name": "Execution", "description": "Run adversary-controlled code"},
        {"id": "TA0003", "name": "Persistence", "description": "Maintain foothold across restarts"},
        {"id": "TA0004", "name": "Privilege Escalation", "description": "Gain higher-level permissions"},
        {"id": "TA0005", "name": "Defense Evasion", "description": "Avoid detection"},
        {"id": "TA0006", "name": "Credential Access", "description": "Steal account credentials"},
        {"id": "TA0007", "name": "Discovery", "description": "Explore the environment"},
        {"id": "TA0008", "name": "Lateral Movement", "description": "Move through the environment"},
        {"id": "TA0009", "name": "Collection", "description": "Gather data of interest"},
        {"id": "TA0011", "name": "Command and Control", "description": "Communicate with compromised systems"},
        {"id": "TA0010", "name": "Exfiltration", "description": "Steal data"},
        {"id": "TA0040", "name": "Impact", "description": "Manipulate, interrupt, or destroy systems"},
    ]
    return json.dumps(tactics)


@tool
def search_mitre_by_keyword(keyword: str) -> str:
    """Search MITRE ATT&CK techniques by keyword (e.g. 'SQL injection', 'phishing', 'RDP')."""
    try:
        objects = _load_mitre()
        keyword_lower = keyword.lower()
        matches = []

        for obj in objects:
            if obj.get("type") == "attack-pattern":
                name = obj.get("name", "").lower()
                desc = obj.get("description", "").lower()
                if keyword_lower in name or keyword_lower in desc[:200]:
                    for ref in obj.get("external_references", []):
                        if ref.get("source_name") == "mitre-attack":
                            matches.append({
                                "id": ref.get("external_id"),
                                "name": obj.get("name"),
                                "tactic": [p.get("phase_name") for p in obj.get("kill_chain_phases", [])],
                            })
                            break

            if len(matches) >= 5:
                break

        return json.dumps({"keyword": keyword, "matches": matches})
    except Exception as e:
        return json.dumps({"error": str(e)})
