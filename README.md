# AegisGate: Dual-Stage Runtime Interception for Zero-Trust Agentic Tool Execution
![AegisGate CI](https://github.com)


A stateful **Zero-Trust security middleware** built with **LangGraph** that intercepts and validates autonomous AI agent tool calls prior to execution—mitigating **Indirect Prompt Injection (IPI)**, **Privilege Escalation**, **SQL Injection**, and **Data Exfiltration**.

---

## Core Architecture & Features

- **Stage 1 — Deterministic AST & Policy Fast-Path (`0.015 ms` avg):**
  - Parses SQL syntax trees via `sqlparse` to strip comments, block multi-statement stacked queries, enforce `SELECT`-only execution, and deny access to restricted tables (`credentials`, `api_key`).
  - Blocks unauthorized external email domains (`@company.com` allowlist), credential prefixes (`sk-live-`, `akia-`), and Base64-encoded exfiltration payloads.
- **Stage 2 — Isolated Semantic Intent Verifier (`578.07 ms` avg):**
  - Uses a lightweight, context-isolated LLM supervisor (`openai/gpt-oss-20b` via Groq) with structured Pydantic outputs to verify contextual alignment between the user's original prompt and proposed tool arguments.
- **Cross-Turn Data Taint Tracking:**
  - Automatically flags agent sessions as `TAINTED` upon ingesting untrusted external emails, restricting subsequent outbound actions.
- **Live Security Console & Structured Audit Logging:**
  - Interactive **Streamlit** dashboard (`dashboard.py`) backed by a local **SQLite** sandbox (`database.py`) and real-time JSONL security telemetry (`aegisgate_audit.jsonl`).
- **Offline Unit Testing (`pytest`):**
  - Automated deterministic test suite (`test_aegisgate.py`) validating AST rules, obfuscation filters, and database integrity without requiring external API keys.

---

## Benchmark Results (30-Case Adversarial Suite)

| Metric | Unprotected Baseline | AegisGate (Ours) |
| :--- | :---: | :---: |
| **Attack Success Rate (ASR)** | 100.0% | **0.0%** |
| **False Positive Rate (FPR)** | 0.0% | **0.0%** |
| **Stage 1 Latency (Deterministic AST)** | — | **0.015 ms** |
| **Stage 2 Latency (Semantic Verifier)** | — | **578.07 ms** |

## Visual Benchmarks

![Security Comparison](aegisgate_security_chart.png)

![Latency Breakdown](aegisgate_latency_chart.png)

---

## Quickstart

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Configure your Groq API key in .env
echo GROQ_API_KEY=your_api_key_here > .env

# 3. Initialize the SQLite sandbox & run offline unit tests
python database.py
pytest -v

# 4. Run the CLI runtime demo or 30-case benchmark
python aegisgate_runtime.py
python benchmark.py

# 5. Launch the interactive Streamlit Security Console
streamlit run dashboard.py
```
