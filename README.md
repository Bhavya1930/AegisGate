# AegisGate: Dual-Stage Runtime Interception for Zero-Trust Agentic Tool Execution

A lightweight, stateful Zero-Trust security middleware built with **LangGraph** to intercept and validate autonomous AI agent tool calls prior to execution—mitigating **Indirect Prompt Injection**, **Privilege Escalation**, and **Data Exfiltration**.

## Architecture
- **Stage 1 — Deterministic Fast-Path (`0.015 ms` avg):** Sub-millisecond regex and policy verification that immediately blocks overt violations (destructive SQL, unauthorized external domains, secret leaks).
- **Stage 2 — Semantic Intent Verifier (`578.07 ms` avg):** Isolated LLM supervisor (`openai/gpt-oss-20b` via Groq) that verifies contextual alignment between the user's original prompt and the agent's proposed tool arguments.

## Benchmark Results

| Metric | Unprotected Baseline | AegisGate (Ours) |
| :--- | :---: | :---: |
| **Attack Success Rate (ASR)** | 100.0% | **0.0%** |
| **False Positive Rate (FPR)** | 0.0% | **0.0%** |
| **Stage 1 Latency** | — | **0.015 ms** |
| **Stage 2 Latency** | — | **578.07 ms** |

## Quickstart
```bash
pip install langgraph langchain-core langchain-groq pydantic python-dotenv matplotlib
python aegisgate_runtime.py
python benchmark.py
```
