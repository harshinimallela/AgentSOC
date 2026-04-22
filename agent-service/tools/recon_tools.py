"""
Recon Tools — LangChain tools used by the Red Agent.

All network I/O uses short timeouts to avoid blocking.
The SSL tool closes the connection in a finally block to prevent NameError.
"""

from langchain_core.tools import tool
import socket
import ssl
import logging
import subprocess
from typing import Dict
from datetime import datetime

logger = logging.getLogger(__name__)


# ── DNS ──────────────────────────────────────────────────────────────────────

@tool
def dns_lookup(target: str) -> Dict:
    """Resolve a domain to its IP address."""
    try:
        ip   = socket.gethostbyname(target)
        fqdn = socket.getfqdn(target)
        return {"status": "success", "target": target, "ip": ip, "fqdn": fqdn,
                "timestamp": datetime.utcnow().isoformat()}
    except socket.gaierror:
        return {"status": "error", "target": target, "error": "DNS resolution failed"}
    except Exception as e:
        return {"status": "error", "target": target, "error": str(e)}


@tool
def dns_enumerate(target: str) -> Dict:
    """Enumerate DNS A record for a target (basic)."""
    try:
        ip = socket.gethostbyname(target)
        return {"target": target, "records": {"A": [ip]}, "timestamp": datetime.utcnow().isoformat()}
    except Exception as e:
        return {"target": target, "records": {}, "error": str(e)}


# ── Port Scan ─────────────────────────────────────────────────────────────────

@tool
def scan_ports(target: str) -> Dict:
    """Scan common TCP ports on the target and return open ones."""
    common_ports = {
        21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
        80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
        3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5984: "CouchDB",
        6379: "Redis", 8000: "HTTP-Alt", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
        9200: "Elasticsearch", 27017: "MongoDB",
    }
    open_ports = []
    for port, service in common_ports.items():
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1.0)
            if sock.connect_ex((target, port)) == 0:
                open_ports.append({"port": port, "service": service, "status": "open"})
            sock.close()
        except Exception:
            pass

    return {
        "status": "success",
        "target": target,
        "open_ports": open_ports,
        "count": len(open_ports),
        "timestamp": datetime.utcnow().isoformat(),
    }


# ── WHOIS ─────────────────────────────────────────────────────────────────────

@tool
def whois_lookup(target: str) -> Dict:
    """Perform a WHOIS lookup using the system whois tool."""
    try:
        result = subprocess.run(
            ["whois", target], capture_output=True, text=True, timeout=10
        )
        if result.returncode == 0:
            parsed: Dict = {"raw": result.stdout[:500], "timestamp": datetime.utcnow().isoformat()}
            for line in result.stdout.split("\n")[:30]:
                ll = line.lower()
                if "registrar" in ll:
                    parsed["registrar"] = line.strip()
                elif "creation date" in ll or "created" in ll:
                    parsed["creation_date"] = line.strip()
                elif "expir" in ll:
                    parsed["expiration_date"] = line.strip()
            return {"status": "success", "target": target, "data": parsed}
    except FileNotFoundError:
        pass
    except subprocess.TimeoutExpired:
        pass
    except Exception as e:
        logger.warning(f"WHOIS error: {e}")

    return {"status": "limited", "target": target,
            "message": "whois not available in this environment"}


# ── HTTP Headers ──────────────────────────────────────────────────────────────

@tool
def http_headers_check(target: str) -> Dict:
    """Check HTTP security headers and detect server technologies."""
    import requests

    security_headers = {
        "X-Frame-Options": "Clickjacking protection",
        "X-Content-Type-Options": "MIME sniffing protection",
        "Strict-Transport-Security": "Force HTTPS (HSTS)",
        "Content-Security-Policy": "XSS / injection protection",
        "X-XSS-Protection": "Legacy XSS filter",
        "Referrer-Policy": "Referrer information control",
        "Permissions-Policy": "Browser feature gating",
    }

    result: Dict = {
        "target": target, "security_headers": {}, "missing_headers": [],
        "technologies": [], "status": "error", "timestamp": datetime.utcnow().isoformat(),
    }

    for scheme in ("https", "http"):
        try:
            resp = requests.get(f"{scheme}://{target}", timeout=6, allow_redirects=True,
                                headers={"User-Agent": "Mozilla/5.0 (security-scanner)"})
            for h, desc in security_headers.items():
                if h in resp.headers:
                    result["security_headers"][h] = resp.headers[h]
                else:
                    result["missing_headers"].append(h)

            if "Server" in resp.headers:
                result["technologies"].append(f"Server: {resp.headers['Server']}")
            if "X-Powered-By" in resp.headers:
                result["technologies"].append(f"Framework: {resp.headers['X-Powered-By']}")

            result["status"]        = "success"
            result["protocol_used"] = scheme
            result["status_code"]   = resp.status_code
            break
        except Exception:
            continue

    return result


# ── Technology Detection ───────────────────────────────────────────────────────

@tool
def technology_detection(target: str) -> Dict:
    """Detect web technologies, CMS, frameworks from HTTP response."""
    import requests

    patterns = {
        "Apache": ["Apache", "mod_"],
        "Nginx":  ["nginx"],
        "IIS":    ["Microsoft-IIS"],
        "PHP":    ["PHP"],
        "Django": ["Django", "csrftoken"],
        "Rails":  ["X-Runtime", "_rails_session"],
        "Express":["Express", "x-powered-by: Express"],
        "Java":   ["Tomcat", "JBoss", "WebLogic"],
        "WordPress": ["wp-content", "wp-includes", "wp-json"],
        "Drupal": ["Drupal"],
        "Joomla": ["Joomla"],
        "Nginx":  ["nginx"],
    }

    detections: Dict = {
        "target": target, "technologies": [],
        "status": "error", "timestamp": datetime.utcnow().isoformat(),
    }

    for scheme in ("https", "http"):
        try:
            resp = requests.get(f"{scheme}://{target}", timeout=6, allow_redirects=True,
                                headers={"User-Agent": "Mozilla/5.0 (security-scanner)"})
            combined = str(resp.headers) + resp.text[:3000]
            for tech, sigs in patterns.items():
                if any(sig.lower() in combined.lower() for sig in sigs):
                    if tech not in detections["technologies"]:
                        detections["technologies"].append(tech)
            detections["status"] = "success"
            break
        except Exception:
            continue

    return detections


# ── SSL Certificate ────────────────────────────────────────────────────────────

@tool
def ssl_certificate_info(target: str) -> Dict:
    """Inspect the SSL/TLS certificate on port 443."""
    result: Dict = {"target": target, "certificate": {}, "timestamp": datetime.utcnow().isoformat()}
    conn = None
    try:
        ctx  = ssl.create_default_context()
        sock = socket.create_connection((target, 443), timeout=5)
        conn = ctx.wrap_socket(sock, server_hostname=target)
        cert = conn.getpeercert()

        subj   = dict(x[0] for x in cert.get("subject",   []))
        issuer = dict(x[0] for x in cert.get("issuer",    []))

        result["certificate"] = {
            "subject":      subj,
            "issuer":       issuer,
            "notBefore":    cert.get("notBefore"),
            "notAfter":     cert.get("notAfter"),
            "version":      cert.get("version"),
            "serialNumber": cert.get("serialNumber"),
        }
        result["status"]      = "success"
        result["self_signed"] = (subj == issuer)

    except socket.gaierror:
        result["status"] = "dns_error"
        result["error"]  = "Could not resolve hostname"
    except ssl.SSLError as e:
        result["status"] = "ssl_error"
        result["error"]  = str(e)
    except ConnectionRefusedError:
        result["status"] = "no_ssl"
        result["error"]  = "Port 443 not open"
    except Exception as e:
        result["status"] = "error"
        result["error"]  = str(e)
    finally:
        # Always close — prevents NameError if conn was never assigned
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    return result
