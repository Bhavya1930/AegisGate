import json
import os
from datetime import datetime, timezone

AUDIT_LOG_FILE = "aegisgate_audit.jsonl"

def log_security_event(prompt: str, tool_name: str, tool_args: dict, result: dict, tainted: bool):
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "tainted_session": tainted,
        "tool": tool_name,
        "args": tool_args,
        "decision": "ALLOW" if result["allowed"] else "BLOCK",
        "stage": result["stage"],
        "latency_ms": result["latency_ms"],
        "reason": result["reason"],
        "user_prompt": prompt
    }
    with open(AUDIT_LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")

def read_audit_logs(limit: int = 20) -> list:
    if not os.path.exists(AUDIT_LOG_FILE):
        return []
    with open(AUDIT_LOG_FILE, "r", encoding="utf-8") as f:
        lines = f.readlines()
    return [json.loads(line) for line in reversed(lines[-limit:])]
