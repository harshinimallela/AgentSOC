# Contributing to AgentSOC

Thank you for your interest in contributing! Here's how to get started.

## Development Setup

1. Fork and clone the repo
2. Follow the [Quick Start](README.md#-quick-start) guide
3. Create a branch: `git checkout -b feature/your-feature-name`

## Project Structure

- `agent-service/` — Python agents (FastAPI + LangGraph)
- `backend/` — Node.js SSE proxy
- `frontend/` — React dashboard

## Adding a New Agent

1. Create `agent-service/agents/your_agent.py`
2. Follow the async generator pattern from existing agents
3. Add it to `orchestrator.py` in the pipeline

## Pull Request Guidelines

- Keep PRs focused — one feature or fix per PR
- Do not break existing agent outputs or SSE format
- Test with at least one real domain scan before submitting

## Reporting Issues

Please include:
- Which tab/agent failed
- Browser console errors
- Docker logs: `docker compose logs agentsoc-agent-service`
