<div align="center">

<img src="frontend/public/favicon.svg" width="80" alt="AgentSOC Logo"/>

# AgentSOC Enterprise

### Multi-Agent Cybersecurity Platform

[![Python](https://img.shields.io/badge/Python-3.11-3776AB?style=flat&logo=python&logoColor=white)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115-009688?style=flat&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![React](https://img.shields.io/badge/React-19-61DAFB?style=flat&logo=react&logoColor=black)](https://react.dev)
[![LangGraph](https://img.shields.io/badge/LangGraph-0.2-FF6B35?style=flat)](https://langchain-ai.github.io/langgraph/)
[![Groq](https://img.shields.io/badge/Groq-Llama_3.3_70B-F55036?style=flat)](https://console.groq.com)
[![License](https://img.shields.io/badge/License-MIT-green?style=flat)](LICENSE)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?style=flat&logo=docker&logoColor=white)](https://docs.docker.com/compose/)

**Autonomous red/blue team agents performing live OSINT reconnaissance, real CVE analysis, MITRE ATT&CK mapping, and NIST SP 800-61 incident response — all streamed in real-time to a production-grade SOC dashboard.**

[Features](#-features) · [Architecture](#-architecture) · [Quick Start](#-quick-start) · [Screenshots](#-screenshots) · [Tech Stack](#-tech-stack)

</div>

---

## 🎯 Overview

AgentSOC is a multi-agent cybersecurity system where autonomous AI agents simulate a full **attack-defense lifecycle**:

- 🔴 **Red Team Agent** — Live OSINT recon: DNS resolution, port scanning, SSL inspection, geolocation, and real CVE lookup via NVD/NIST API
- 🔵 **Blue Team Agent** — MITRE ATT&CK v14 threat mapping, risk scoring (0–100), Sigma detection rules, and mitigation roadmaps
- 🟠 **Containment Agent** — Executable SOC runbooks with real `iptables`, AWS CLI, and Azure CLI firewall commands
- 🟢 **Reporting Agent** — NIST SP 800-61 incident reports with CIA impact assessment, exportable as JSON and HTML
- 🟣 **Triage Agent** — Target classification, compliance framework identification, and agent routing

All agents run concurrently and stream results live to the dashboard via **Server-Sent Events (SSE)**.

---

## ✨ Features

| Feature | Description |
|---|---|
| 🔍 **Real OSINT Recon** | DNS, async port scanning, HTTP headers, SSL cert inspection, ipinfo.io geolocation |
| 🛡️ **Real CVE Data** | NVD/NIST API with CVSS v3.1 scores per detected technology |
| 🎯 **MITRE ATT&CK v14** | All 14 tactics mapped with technique IDs, confidence scores, and detection hints |
| ⚔️ **Kill Chain View** | 9-stage attack lifecycle visualization with active stage highlighting |
| 📊 **Threat Scoring** | 0–100 blended score from red team surface + blue team confidence |
| 🛠️ **SOC Runbook** | Real `iptables` + `aws ec2` + `systemctl` commands, step-by-step with verification |
| 📋 **NIST IR Report** | Full SP 800-61 report — CIA triad, response actions, lessons learned |
| 📥 **Export Reports** | Download as JSON or styled HTML |
| 🧠 **RAG Memory** | ChromaDB stores past incidents for future context correlation |
| ⚡ **Real-time SSE** | Every agent step streamed live, no polling |
| 🌗 **Dark / Light Mode** | Persisted to localStorage |
| 🆓 **Free LLM** | Groq (Llama 3.3 70B) — 14,400 free requests/day, no credit card |

---

## 🏗️ Architecture

```
Browser  →  Backend (Express :3001)  →  Agent Service (FastAPI :8001)
                  ↕ SSE stream                    ↕
                                     ┌────────────┴────────────┐
                                  Triage Agent           Red Team Agent
                                  (Groq LLM)          (Real network calls)
                                                             ↕
                                                    NVD/NIST CVE API
                                                    ipinfo.io OSINT
                                                    DNS + Port scan
                                                    SSL Certificate
                                                             ↕
                                               Blue Team Agent    Containment Agent
                                               (Groq LLM)         (Groq LLM)
                                                             ↕
                                                    Reporting Agent
                                                    (Groq LLM)
                                                             ↕
                                                    ChromaDB RAG Memory
```

---

## 🚀 Quick Start

### Prerequisites
- [Docker](https://docs.docker.com/get-docker/) + [Docker Compose](https://docs.docker.com/compose/install/)
- Free [Groq API Key](https://console.groq.com) ← takes 2 minutes, no credit card

### 1. Clone the Repository

```bash
git clone https://github.com/yourusername/agentsoc.git
cd agentsoc
```

### 2. Configure Environment

```bash
cp .env.example .env
```

Open `.env` and add your Groq API key:

```env
GROQ_API_KEY=gsk_xxxxxxxxxxxxxxxxxxxxxxxxxxxx
GROQ_MODEL=llama-3.3-70b-versatile
```

> **That's the only required key.** Everything else has sensible defaults.

### 3. Run

```bash
docker compose up --build
```

Open **http://localhost:5173** in your browser.

Enter any domain (e.g. `example.com`, `github.com`) and click **Scan**.

---

## 🖥️ Local Development (No Docker)

**Agent Service (Python/FastAPI)**
```bash
cd agent-service
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
uvicorn main:app --host 0.0.0.0 --port 8001 --reload
```

**Backend (Node.js/Express)**
```bash
cd backend
npm install
node server.js
```

**Frontend (React/Vite)**
```bash
cd frontend
npm install
npm run dev
# → http://localhost:5173
```

---

## 🤖 Agent Details

### Triage Agent
Classifies the target (domain/IP/cloud), estimates threat surface, identifies applicable compliance frameworks (GDPR, SOC2, PCI-DSS), and creates a routing plan for downstream agents.

### Red Team Agent
Performs real network reconnaissance — no LLM needed:
- Async concurrent port scan (20 common ports)
- HTTP security header analysis
- Technology fingerprinting (Apache, Nginx, PHP, WordPress, etc.)
- SSL/TLS certificate inspection
- OSINT geolocation via ipinfo.io
- **Real CVE lookup** from NVD/NIST API with CVSS v3.1 scores

### Blue Team Agent
Powered by Groq (Llama 3.3 70B):
- Maps findings to MITRE ATT&CK v14 techniques
- Calculates blended threat score (0–100)
- Generates Sigma YAML detection rules
- Creates prioritized mitigation roadmap (quick wins / short-term / long-term)

### Containment Agent
Generates a complete SOC response plan:
- Executable `iptables` firewall rules
- AWS CLI and Azure CLI equivalents
- Service isolation commands
- Step-by-step SOC runbook with verification steps

### Reporting Agent
Produces NIST SP 800-61 Rev 2 compliant reports:
- Executive summary (C-suite language)
- CIA triad impact assessment
- Timeline of incident phases
- Prioritized response actions with owners and deadlines
- Compliance gap analysis

---

## 🆓 Free LLM Options

| Provider | Free Limit | Model | Setup |
|---|---|---|---|
| **Groq** ⭐ Recommended | 14,400 req/day | Llama 3.3 70B | [console.groq.com](https://console.groq.com) |
| **Google Gemini** | 1,500 req/day | Gemini 1.5 Flash | [aistudio.google.com](https://aistudio.google.com) |
| **Ollama** | Unlimited (local) | Llama 3.3 / Mistral | [ollama.com](https://ollama.com) |

To switch provider, update `.env`:
```env
# Groq (default)
LLM_PROVIDER=groq
GROQ_API_KEY=gsk_...

# OR Gemini
LLM_PROVIDER=gemini
GOOGLE_API_KEY=AIza...

# OR Ollama (no key needed)
LLM_PROVIDER=ollama
```

---

## 📁 Project Structure

```
agentsoc/
├── 📄 docker-compose.yml          # Full stack orchestration
├── 📄 .env.example                # Environment template
├── 📄 .gitignore
├── 📄 LICENSE
│
├── 🐍 agent-service/              # FastAPI + LangGraph backend
│   ├── main.py                    # API entry point + SSE endpoint
│   ├── orchestrator.py            # Agent pipeline coordinator
│   ├── llm_provider.py            # Groq/Gemini/Ollama factory
│   ├── requirements.txt
│   ├── Dockerfile
│   ├── agents/
│   │   ├── triage_agent.py        # Target classification
│   │   ├── red_agent.py           # OSINT + CVE recon (no LLM)
│   │   ├── blue_agent.py          # MITRE ATT&CK mapping
│   │   ├── containment_agent.py   # SOC runbook generation
│   │   └── reporting_agent.py     # NIST IR report
│   ├── rag/
│   │   └── engine.py              # ChromaDB vector memory
│   └── tools/
│       ├── recon_tools.py         # Port scan, SSL, HTTP headers
│       └── mitre_tools.py         # MITRE ATT&CK lookups
│
├── 🟢 backend/                    # Node.js Express SSE proxy
│   ├── server.js
│   ├── package.json
│   └── Dockerfile
│
└── ⚛️  frontend/                  # React + Vite dashboard
    ├── src/
    │   ├── App.jsx                # Full SOC dashboard (1071 lines)
    │   ├── App.css                # Glassmorphism styles
    │   ├── index.css
    │   └── main.jsx
    ├── package.json
    ├── vite.config.js
    ├── tailwind.config.js
    └── Dockerfile
```

---

## 🛠️ Tech Stack

**AI & Orchestration**
- [LangGraph](https://langchain-ai.github.io/langgraph/) — multi-agent workflow orchestration
- [LangChain](https://langchain.com/) — LLM abstractions and tool calling
- [Groq](https://groq.com/) — ultra-fast Llama 3.3 70B inference (free tier)
- [ChromaDB](https://trychroma.com/) — vector database for RAG memory

**Backend**
- [FastAPI](https://fastapi.tiangolo.com/) — async Python API with SSE streaming
- [uvicorn](https://uvicorn.org/) — ASGI server
- [httpx](https://www.python-httpx.org/) — async HTTP for CVE/OSINT fetching
- [Express.js](https://expressjs.com/) — Node.js SSE proxy

**Frontend**
- [React 19](https://react.dev/) — UI framework
- [Vite](https://vitejs.dev/) — build tool
- [Tailwind CSS](https://tailwindcss.com/) — utility-first styling
- [Framer Motion](https://www.framer.com/motion/) — animations
- [Recharts](https://recharts.org/) — data visualizations
- [Lucide React](https://lucide.dev/) — icons

**Data Sources**
- [NVD/NIST CVE API](https://nvd.nist.gov/developers/vulnerabilities) — real CVE data with CVSS scores
- [ipinfo.io](https://ipinfo.io/) — IP geolocation and ASN lookup
- [MITRE ATT&CK](https://attack.mitre.org/) — threat intelligence framework

**Infrastructure**
- [Docker](https://docker.com/) + [Docker Compose](https://docs.docker.com/compose/)

---

## 🔧 Environment Variables

| Variable | Required | Description |
|---|---|---|
| `GROQ_API_KEY` | ✅ Yes | Groq API key — free at [console.groq.com](https://console.groq.com) |
| `GROQ_MODEL` | ❌ No | Model name (default: `llama-3.3-70b-versatile`) |
| `GOOGLE_API_KEY` | ❌ No | Gemini fallback — free at [aistudio.google.com](https://aistudio.google.com) |
| `API_KEY_SECRET` | ❌ No | Internal service auth (leave empty for dev) |
| `ALLOWED_ORIGINS` | ❌ No | CORS origins (default: `http://localhost:5173`) |
| `CHROMA_HOST` | ❌ No | ChromaDB host (default: `agentsoc-chroma`) |

---

## 🐛 Troubleshooting

**Scan produces no AI output (empty MITRE / Containment / Report tabs)**
→ Your Groq API key is missing or invalid. Check `.env` and restart:
```bash
docker compose restart agentsoc-agent-service
```

**Rate limit error (429)**
→ Free Groq tier: 6,000 tokens/min. Wait 60 seconds or switch to a faster model:
```env
GROQ_MODEL=llama-3.1-8b-instant
```

**Port already in use**
```bash
lsof -ti:8001 | xargs kill -9   # agent service
lsof -ti:3001 | xargs kill -9   # backend
lsof -ti:5173 | xargs kill -9   # frontend
```

**Ollama not connecting in Docker**
```env
OLLAMA_BASE_URL=http://host.docker.internal:11434
```

---

## 📄 License

This project is licensed under the **MIT License** — see [LICENSE](LICENSE) for details.

---

## 🙋 Author

Built as a portfolio project demonstrating multi-agent AI systems applied to cybersecurity.

**Tech used:** LangGraph · Groq · FastAPI · React · MITRE ATT&CK · NIST SP 800-61

---

<div align="center">

⭐ **Star this repo** if you found it useful!

</div>
