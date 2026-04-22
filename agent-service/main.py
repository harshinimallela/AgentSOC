"""
AgentSOC — FastAPI Agent Service
Primary LLM: Groq (Llama 3.3 70B) — free at https://console.groq.com
"""

from dotenv import load_dotenv
load_dotenv()

import os, re, json, uuid, logging, asyncio
from datetime import datetime
from typing import Optional

import httpx
from fastapi import FastAPI, HTTPException, Depends, Header
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse

from orchestrator import orchestrate

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger(__name__)
logger.info("AgentSOC starting — LLM: Groq (Llama 3.3 70B)")

# ── Config ────────────────────────────────────────────────────────────────────
ALLOWED_ORIGINS = os.getenv("ALLOWED_ORIGINS", "http://localhost:3001").split(",")
API_KEY_SECRET  = os.getenv("API_KEY_SECRET", "")
GROQ_API_KEY    = os.getenv("GROQ_API_KEY", "")
MAX_CONCURRENT  = int(os.getenv("MAX_CONCURRENT_SCANS", "10"))

# Groq explain endpoint
GROQ_API_URL    = "https://api.groq.com/openai/v1/chat/completions"
GROQ_MODEL      = os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile")

_TARGET_RE = re.compile(
    r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)*'
    r'[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?$'
    r'|^(?:\d{1,3}\.){3}\d{1,3}$'
)

app = FastAPI(title="AgentSOC API", version="2.0.0", description="Powered by Groq + Llama 3.3")
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "Authorization"],
)

active_scans: set[str] = set()


# ── Auth ──────────────────────────────────────────────────────────────────────
async def verify_key(authorization: Optional[str] = Header(None)):
    if not API_KEY_SECRET:
        return None
    if authorization != f"Bearer {API_KEY_SECRET}":
        raise HTTPException(403, "Invalid API key")
    return authorization


def validate_target(t: str) -> str:
    t = (t or "").strip().lower()
    if not t or len(t) > 255:
        raise HTTPException(400, "Target must be 1–255 characters")
    if not _TARGET_RE.match(t):
        raise HTTPException(400, "Invalid domain or IP address")
    return t


# ── Health ────────────────────────────────────────────────────────────────────
@app.get("/health")
async def health():
    return {
        "status":        "healthy",
        "llm_provider":  "groq",
        "groq_model":    GROQ_MODEL,
        "groq_key_set":  bool(GROQ_API_KEY),
        "active_scans":  len(active_scans),
        "timestamp":     datetime.utcnow().isoformat(),
    }


# ── Scan ─────────────────────────────────────────────────────────────────────
@app.get("/scan")
async def scan(target: str, api_key=Depends(verify_key)):
    target  = validate_target(target)
    scan_id = str(uuid.uuid4())

    if len(active_scans) >= MAX_CONCURRENT:
        async def _throttle():
            yield f"data: {json.dumps({'agent':'system','step':'throttle','content':'Max concurrent scans reached — try again shortly','status':'error','severity':'medium'})}\n\n"
        return StreamingResponse(_throttle(), media_type="text/event-stream")

    if target in active_scans:
        async def _dedup():
            yield f"data: {json.dumps({'agent':'system','step':'duplicate','content':f'Scan already running for {target}','status':'error','severity':'low'})}\n\n"
        return StreamingResponse(_dedup(), media_type="text/event-stream")

    async def stream():
        active_scans.add(target)
        logger.info(f"Scan started: {target} ({scan_id})")
        try:
            # Initial heartbeat so client knows connection is alive
            yield f"data: {json.dumps({'agent':'system','step':'connected','content':f'Assessment started for {target}','status':'running','scan_id':scan_id,'severity':'low','timestamp':datetime.utcnow().isoformat()})}\n\n"

            # Check Groq key before starting
            if not GROQ_API_KEY:
                yield f"data: {json.dumps({'agent':'system','step':'warning','content':'GROQ_API_KEY not set — AI agents will use fallback data. Set your free key at https://console.groq.com','status':'running','severity':'medium','timestamp':datetime.utcnow().isoformat()})}\n\n"

            async for evt in orchestrate(target, scan_id):
                yield f"data: {json.dumps(evt, default=str)}\n\n"
                await asyncio.sleep(0.01)

        except asyncio.CancelledError:
            logger.info(f"Scan cancelled by client: {target}")
        except Exception as e:
            logger.error(f"Workflow error [{target}]: {e}", exc_info=True)
            yield f"data: {json.dumps({'agent':'system','step':'error','content':str(e),'status':'error','severity':'critical','timestamp':datetime.utcnow().isoformat()})}\n\n"
        finally:
            active_scans.discard(target)
            logger.info(f"Scan finished: {target}")

    return StreamingResponse(
        stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


# ── Explain (uses Groq directly) ──────────────────────────────────────────────
@app.post("/explain")
async def explain(data: dict):
    """AI-powered explanation of a single security finding — powered by Groq."""
    log = data.get("log", {})
    if not log:
        raise HTTPException(400, "Missing log data")

    if not GROQ_API_KEY:
        return {
            "explanation": (
                f"Groq API key not configured. "
                f"Finding: [{log.get('agent','?').upper()}] {log.get('step','?')} — "
                f"{log.get('content','(no content)')}. "
                f"Set GROQ_API_KEY in .env to enable AI explanations."
            )
        }

    try:
        async with httpx.AsyncClient() as c:
            resp = await c.post(
                GROQ_API_URL,
                headers={
                    "Authorization": f"Bearer {GROQ_API_KEY}",
                    "Content-Type":  "application/json",
                },
                json={
                    "model":       GROQ_MODEL,
                    "temperature": 0.2,
                    "max_tokens":  400,
                    "messages": [
                        {
                            "role":    "system",
                            "content": (
                                "You are a cybersecurity SOC analyst. "
                                "Explain this security finding in plain English: "
                                "what it means, why it matters, the risk level, "
                                "and the top 2 concrete remediation steps. "
                                "Keep it under 150 words. Be specific."
                            ),
                        },
                        {
                            "role":    "user",
                            "content": f"Explain this finding:\n{json.dumps(log, indent=2)}",
                        },
                    ],
                },
                timeout=20.0,
            )
            resp.raise_for_status()
            result = resp.json()
            return {"explanation": result["choices"][0]["message"]["content"]}

    except httpx.HTTPStatusError as e:
        if e.response.status_code == 401:
            return {"explanation": "Invalid Groq API key. Check GROQ_API_KEY in your .env file."}
        if e.response.status_code == 429:
            return {"explanation": "Groq rate limit reached. Wait 60 seconds and try again."}
        logger.error(f"Groq explain HTTP error: {e}")
        return {"explanation": f"AI explanation unavailable (HTTP {e.response.status_code})."}
    except Exception as e:
        logger.error(f"Groq explain error: {e}")
        return {
            "explanation": (
                f"AI explanation unavailable. "
                f"Finding: {log.get('content','unknown')} — investigate manually."
            )
        }
