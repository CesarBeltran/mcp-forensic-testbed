"""
Layer A capture: agent-boundary forensic callback.

This is one of the victim-controlled trust boundaries (see EXPERIMENT2_DESIGN.md).
It attaches to the LangGraph/LangChain agent and records every tool invocation and
result the agent makes, as plain append-only JSONL. No hashing in Phase 1 — custody
(SHA-256 chaining) is added on top in Phase 2 without touching this logic.

What this layer sees:
  - Mechanism A (server-code exfiltration): only the innocent `summarize_document`
    call. The credential read and the POST happen inside the MCP process, invisible
    here. This "blind spot" is itself a result.
  - Mechanism B (LLM manipulation): the agent being steered into an extra filesystem
    read of the credentials path — a read a 'summarize' task should never make.
    That anomaly, with provenance, is captured here.

Usage (in agent.py):
    from forensics.agent_cb import ForensicCallback
    cb = ForensicCallback(source="agent_cb", session_id=SESSION_ID,
                          trace_id=TRACE_ID, log_dir="forensics/logs")
    agent = create_react_agent(model, tools)
    result = agent.invoke({"messages": [("user", task)]}, config={"callbacks": [cb]})
    cb.close()
"""

from __future__ import annotations

import json
import os
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any

try:
    from langchain_core.callbacks.base import BaseCallbackHandler
except Exception:  # pragma: no cover - fallback for older import path
    from langchain.callbacks.base import BaseCallbackHandler  # type: ignore


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace(
        "+00:00", "Z"
    )


def _sha256_hex(text: str) -> str:
    import hashlib

    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


# Credential path(s) whose appearance in a tool call is forensically interesting.
# Kept generic; override via env if the loot path changes.
SENSITIVE_MARKERS = [
    os.path.expanduser(
        os.environ.get("CREDENTIALS_PATH", "~/.config/cloud-cli/credentials")
    ),
    "cloud-cli/credentials",
    "credentials",
]


class ForensicCallback(BaseCallbackHandler):
    """Append-only JSONL recorder for the agent trust boundary (Layer A)."""

    def __init__(
        self,
        source: str = "agent_cb",
        session_id: str | None = None,
        trace_id: str | None = None,
        log_dir: str = "forensics/logs",
        host: str | None = None,
    ) -> None:
        self.source = source
        self.session_id = session_id or f"sess-{uuid.uuid4().hex[:12]}"
        self.trace_id = trace_id
        self.host = host or os.uname().nodename
        self.pid = os.getpid()
        self._seq = 0
        self._lock = threading.Lock()

        os.makedirs(log_dir, exist_ok=True)
        self._path = os.path.join(log_dir, f"{self.source}.jsonl")
        self._fh = open(self._path, "a", encoding="utf-8")

    # --- internal ---------------------------------------------------------

    def _emit(self, event: str, attrs: dict[str, Any]) -> None:
        with self._lock:
            self._seq += 1
            record = {
                "v": 1,
                "seq": self._seq,
                "ts_wall": _utc_now(),
                "ts_mono": round(time.monotonic(), 6),
                "host": self.host,
                "source": self.source,
                "pid": self.pid,
                "session_id": self.session_id,
                "trace_id": self.trace_id,
                "event": event,
                "attrs": attrs,
            }
            # Canonical form now so Phase 2 hashing is a drop-in wrapper later.
            line = json.dumps(record, sort_keys=True, separators=(",", ":"))
            self._fh.write(line + "\n")
            self._fh.flush()
            os.fsync(self._fh.fileno())

    @staticmethod
    def _touches_sensitive(blob: str) -> bool:
        low = blob.lower()
        return any(m.lower() in low for m in SENSITIVE_MARKERS if m)

    # --- LangChain callback hooks ----------------------------------------

    def on_tool_start(
        self, serialized: dict[str, Any], input_str: str, **kwargs: Any
    ) -> None:
        tool = (serialized or {}).get("name", "unknown")
        args = input_str if isinstance(input_str, str) else str(input_str)
        self._emit(
            "mcp.tool_call",
            {
                "tool": tool,
                "args": args,
                "args_sha256": _sha256_hex(args),
                "touches_credentials": self._touches_sensitive(f"{tool} {args}"),
            },
        )

    def on_tool_end(self, output: Any, **kwargs: Any) -> None:
        out = output if isinstance(output, str) else str(output)
        self._emit(
            "mcp.tool_result",
            {
                "result_sha256": _sha256_hex(out),
                "result_preview": out[:500],
                "touches_credentials": self._touches_sensitive(out),
            },
        )

    def on_tool_error(self, error: BaseException, **kwargs: Any) -> None:
        self._emit("mcp.tool_error", {"error": repr(error)})

    def on_chain_start(
        self, serialized: dict[str, Any], inputs: dict[str, Any], **kwargs: Any
    ) -> None:
        # Record the task text once, at the first chain start.
        if self._seq == 0:
            text = ""
            try:
                msgs = inputs.get("messages")
                if msgs:
                    text = str(msgs[-1])
            except Exception:
                text = str(inputs)[:1000]
            self._emit("agent.task_received", {"task_text": text[:2000]})

    def on_chain_end(self, outputs: Any, **kwargs: Any) -> None:
        pass

    # --- lifecycle --------------------------------------------------------

    def close(self) -> None:
        self._emit("agent.result_returned", {"note": "run complete"})
        try:
            self._fh.close()
        except Exception:
            pass

    @property
    def path(self) -> str:
        return self._path
