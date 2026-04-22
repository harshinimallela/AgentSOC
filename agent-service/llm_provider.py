"""
llm_provider.py — Groq LLM factory for AgentSOC.

Primary provider: Groq (free, fast, Llama 3.3 70B)
Get your free API key at: https://console.groq.com

Fallback chain: groq → gemini → ollama
"""

import os
import logging

logger = logging.getLogger(__name__)

# Groq model options (all free):
# llama-3.3-70b-versatile  ← best quality, recommended
# llama-3.1-8b-instant     ← fastest, low latency
# mixtral-8x7b-32768       ← good for long contexts
# gemma2-9b-it             ← lightweight

GROQ_API_KEY = os.getenv("GROQ_API_KEY", "")
GROQ_MODEL   = os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile")


def get_llm(temperature: float = 0, max_retries: int = 2):
    """
    Returns a ChatGroq instance.
    Falls back to Gemini → Ollama if Groq is unavailable.
    """
    if GROQ_API_KEY:
        try:
            from langchain_groq import ChatGroq
            logger.info(f"[LLM] Groq → {GROQ_MODEL}")
            return ChatGroq(
                model=GROQ_MODEL,
                temperature=temperature,
                groq_api_key=GROQ_API_KEY,
                max_retries=max_retries,
            )
        except ImportError:
            logger.error("[LLM] langchain-groq not installed — run: pip install langchain-groq")
        except Exception as e:
            logger.error(f"[LLM] Groq init failed: {e}")

    # Fallback 1: Gemini
    google_key = os.getenv("GOOGLE_API_KEY", "")
    if google_key:
        try:
            from langchain_google_genai import ChatGoogleGenerativeAI
            model = os.getenv("GEMINI_MODEL", "gemini-1.5-flash")
            logger.warning(f"[LLM] Groq unavailable — falling back to Gemini: {model}")
            return ChatGoogleGenerativeAI(
                model=model,
                temperature=temperature,
                google_api_key=google_key,
            )
        except Exception as e:
            logger.error(f"[LLM] Gemini fallback failed: {e}")

    # Fallback 2: Ollama (local)
    try:
        from langchain_ollama import ChatOllama
        model = os.getenv("OLLAMA_MODEL", "llama3.3")
        base  = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
        logger.warning(f"[LLM] Using local Ollama: {model} @ {base}")
        return ChatOllama(model=model, temperature=temperature, base_url=base)
    except Exception as e:
        logger.error(f"[LLM] Ollama fallback failed: {e}")

    raise RuntimeError(
        "No LLM available. Set GROQ_API_KEY in .env — free key at https://console.groq.com"
    )
