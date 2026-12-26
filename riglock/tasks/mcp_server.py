"""Minimal zero-dependency stdio MCP server exposing 4 atomic RigLock tools.

Speaks newline-delimited JSON-RPC 2.0 over stdin/stdout. Stdout is reserved
strictly for JSON-RPC messages; diagnostics go to stderr only.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from collections.abc import Iterable
from typing import Any, TextIO

from riglock import __version__
from riglock.dispatch import DispatchError
from riglock.tasks import TaskError, TaskManager
import riglock.tasks.invariants as invariants
import riglock.tasks.prompt as prompt_mod
import riglock.tasks.proof as proof_mod

PROTOCOL_VERSION = "2024-11-05"

TOOLS: tuple[dict[str, Any], ...] = (
    {
        "name": "acquire_scope",
        "description": (
            "Acquire a task write lock and create an isolated task worktree "
            "via RigLock task init."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string", "description": "Unique task identifier."},
                "paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Repository-relative paths to lock for writing.",
                },
                "risk": {
                    "type": "string",
                    "enum": ["fast", "standard", "high"],
                    "description": "Optional requested risk tier (cannot downgrade policy).",
                },
                "provider": {"type": "string", "description": "Author provider name."},
                "author_dispatch_id": {"type": "string", "description": "Author dispatch ID."},
                "feature": {"type": "string", "description": "Feature ID in .project/FEATURE_MAP.json."},
                "spec_tests": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Spec/acceptance test files to SHA-256 hash-lock.",
                },
                "offline": {"type": "boolean", "description": "Disable pushes locally."},
                "pid": {"type": "integer", "description": "Optional owning process PID."},
            },
            "required": ["task_id"],
        },
    },
    {
        "name": "get_sliced_context",
        "description": (
            "Assemble a safe 4-part dependency-graph sliced prompt with symlink "
            "confinement and token budgeting via RigLock task prompt."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string", "description": "Existing task identifier."},
                "goal": {"type": "string", "description": "Task goal included in Part 1."},
                "max_tokens": {
                    "type": "integer",
                    "description": "Hard estimated token budget (default: 8000).",
                },
            },
            "required": ["task_id"],
        },
    },
    {
        "name": "verify_change",
        "description": (
            "Run scrubbed-env verification gates (AST assertion preservation, invariants, "
            "ratchet, failure fingerprint) and build a riglock-proof-v1 envelope."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string", "description": "Existing task identifier."},
                "provider": {"type": "string", "description": "Optional author provider."},
                "risk": {
                    "type": "string",
                    "enum": ["fast", "standard", "high"],
                    "description": "Optional risk tier (cannot downgrade policy).",
                },
                "dispatch_id": {"type": "string", "description": "Author dispatch ID."},
                "verifier_dispatch_id": {"type": "string", "description": "Independent verifier dispatch ID."},
                "verifier_provider": {"type": "string", "description": "Verifier provider name."},
                "verifier_worktree": {"type": "string", "description": "Verifier worktree path."},
                "verdict": {"type": "string", "description": "Verifier verdict (default: PASS)."},
                "test_cmd": {"type": "string", "description": "Optional targeted regression test command."},
                "timeout": {"type": "number", "description": "Gate/test timeout in seconds (default: 120)."},
                "proof_out": {"type": "string", "description": "Optional output path for riglock-proof-v1 JSON."},
            },
            "required": ["task_id"],
        },
    },
    {
        "name": "record_invariant",
        "description": (
            "Self-verify an invariant against its red_example (must fail) and "
            "green_example (must pass), then persist it to .riglock/invariants/<id>.json."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "id": {"type": "string", "description": "Invariant identifier."},
                "description": {"type": "string", "description": "Short rule description."},
                "rule_type": {
                    "type": "string",
                    "enum": ["forbidden_regex", "forbidden_import", "forbidden_call"],
                },
                "pattern": {"type": "string", "description": "Regex, import module, or call name."},
                "path_globs": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Repository-relative file globs.",
                },
                "red_example": {"type": "string", "description": "Snippet that MUST violate the invariant."},
                "green_example": {"type": "string", "description": "Snippet that MUST pass the invariant."},
            },
            "required": ["id", "description", "rule_type", "pattern", "path_globs", "red_example", "green_example"],
        },
    },
)


def _tool_result(payload: dict[str, Any], *, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, separators=(",", ":"))}],
        "isError": is_error,
    }


def _jsonrpc_error(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


class RigLockMCPServer:
    """Thin unprivileged JSON-RPC 2.0 server wrapping the riglock.tasks kernel."""

    def __init__(
        self,
        repo: str | Path = ".",
        *,
        state_root: str | Path | None = None,
        hmac_key_file: str | Path | None = None,
        manifest: str | Path | None = None,
    ) -> None:
        self.repo = Path(repo).expanduser().resolve()
        self.state_root = state_root
        self.hmac_key_file = hmac_key_file
        self.manifest = manifest

    def _manager(self, pid: int | None = None) -> TaskManager:
        return TaskManager(
            self.repo,
            state_root=self.state_root,
            hmac_key_file=self.hmac_key_file,
            manifest=self.manifest,
            pid=pid,
        )

    def _call_acquire_scope(self, args: dict[str, Any]) -> dict[str, Any]:
        task_id = str(args.get("task_id") or "").strip()
        if not task_id:
            return _tool_result({"status": "fail", "code": "MISSING_TASK_ID", "error": "task_id is required."}, is_error=True)
        paths = args.get("paths") or []
        spec_tests = args.get("spec_tests") or None
        pid_raw = args.get("pid")
        pid = int(pid_raw) if isinstance(pid_raw, int) and not isinstance(pid_raw, bool) else None
        manager = self._manager(pid=pid)
        out = manager.init(
            task_id,
            risk=args.get("risk") or None,
            paths=list(paths) if isinstance(paths, list) else [],
            provider=args.get("provider") or None,
            author_dispatch_id=args.get("author_dispatch_id") or None,
            feature=str(args.get("feature") or ""),
            offline=bool(args.get("offline", False)),
            spec_tests=list(spec_tests) if isinstance(spec_tests, list) else None,
        )
        return _tool_result(out, is_error=(out.get("status") == "fail"))

    def _call_get_sliced_context(self, args: dict[str, Any]) -> dict[str, Any]:
        task_id = str(args.get("task_id") or "").strip()
        if not task_id:
            return _tool_result({"status": "fail", "code": "MISSING_TASK_ID", "error": "task_id is required."}, is_error=True)
        max_tokens_raw = args.get("max_tokens", prompt_mod.DEFAULT_MAX_TOKENS)
        max_tokens = int(max_tokens_raw) if isinstance(max_tokens_raw, int) and not isinstance(max_tokens_raw, bool) else prompt_mod.DEFAULT_MAX_TOKENS
        out = prompt_mod.build_task_prompt(
            self._manager(),
            task_id,
            goal=str(args.get("goal") or ""),
            max_tokens=max_tokens,
        )
        return _tool_result(out, is_error=(out.get("status") == "fail"))

    def _call_verify_change(self, args: dict[str, Any]) -> dict[str, Any]:
        task_id = str(args.get("task_id") or "").strip()
        if not task_id:
            return _tool_result({"status": "fail", "code": "MISSING_TASK_ID", "error": "task_id is required."}, is_error=True)
        timeout_raw = args.get("timeout", 120.0)
        timeout = float(timeout_raw) if isinstance(timeout_raw, (int, float)) and not isinstance(timeout_raw, bool) else 120.0
        manager = self._manager()
        gate_out = manager.gate(
            task_id,
            dispatch_id=args.get("dispatch_id") or None,
            provider=args.get("provider") or None,
            risk=args.get("risk") or None,
            timeout=timeout,
            verifier_dispatch_id=str(args.get("verifier_dispatch_id") or ""),
            verifier_provider=str(args.get("verifier_provider") or ""),
            verifier_worktree=str(args.get("verifier_worktree") or ""),
            verdict=str(args.get("verdict") or "PASS"),
        )
        proof_out: dict[str, Any] | None = None
        proof_error: str | None = None
        try:
            proof_out = proof_mod.prove_task(
                manager,
                task_id,
                test_cmd=args.get("test_cmd") or None,
                out_path=args.get("proof_out") or None,
                timeout=timeout,
            )
        except Exception as exc:
            proof_error = str(exc)

        combined: dict[str, Any] = {
            "status": gate_out.get("status", "ok"),
            "gate": gate_out,
            "proof": proof_out,
        }
        if proof_error:
            combined["proof_error"] = proof_error
        is_err = (gate_out.get("status") == "fail") or (proof_error is not None)
        return _tool_result(combined, is_error=is_err)

    def _call_record_invariant(self, args: dict[str, Any]) -> dict[str, Any]:
        spec = {
            "schema": invariants.SCHEMA,
            "id": args.get("id", ""),
            "description": args.get("description", ""),
            "rule_type": args.get("rule_type", ""),
            "pattern": args.get("pattern", ""),
            "path_globs": list(args.get("path_globs") or []) if isinstance(args.get("path_globs"), list) else [],
            "red_example": args.get("red_example", ""),
            "green_example": args.get("green_example", ""),
        }
        out = invariants.add_invariant(self.repo, spec)
        return _tool_result(out, is_error=(out.get("status") != "pass"))

    def handle_request(self, message: dict[str, Any]) -> dict[str, Any] | None:
        """Process one JSON-RPC 2.0 message. Returns None for notifications."""
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return _jsonrpc_error(message.get("id") if isinstance(message, dict) else None, -32600, "Invalid Request")

        method = message.get("method")
        req_id = message.get("id")
        is_notification = "id" not in message
        raw_params = message.get("params")
        params: dict[str, Any] = raw_params if isinstance(raw_params, dict) else {}

        if method == "notifications/initialized":
            return None

        if method == "ping":
            return None if is_notification else {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "initialize":
            client_proto = params.get("protocolVersion")
            proto = client_proto if isinstance(client_proto, str) and client_proto.strip() else PROTOCOL_VERSION
            result = {
                "protocolVersion": proto,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "riglock", "version": __version__},
            }
            return None if is_notification else {"jsonrpc": "2.0", "id": req_id, "result": result}

        if method == "tools/list":
            return None if is_notification else {"jsonrpc": "2.0", "id": req_id, "result": {"tools": list(TOOLS)}}

        if method == "tools/call":
            name = params.get("name")
            arguments = params.get("arguments")
            if not isinstance(arguments, dict):
                arguments = {}
            if name == "acquire_scope":
                handler = self._call_acquire_scope
            elif name == "get_sliced_context":
                handler = self._call_get_sliced_context
            elif name == "verify_change":
                handler = self._call_verify_change
            elif name == "record_invariant":
                handler = self._call_record_invariant
            else:
                return None if is_notification else _jsonrpc_error(req_id, -32601, f"Unknown tool: {name}")
            try:
                tool_res = handler(arguments)
            except TaskError as exc:
                tool_res = _tool_result({"status": "fail", "code": exc.code, "error": str(exc), **exc.extra}, is_error=True)
            except DispatchError as exc:
                tool_res = _tool_result({"status": "fail", "code": exc.code, "error": str(exc)}, is_error=True)
            except Exception as exc:
                tool_res = _tool_result({"status": "fail", "code": "TOOL_ERROR", "error": str(exc)}, is_error=True)
            return None if is_notification else {"jsonrpc": "2.0", "id": req_id, "result": tool_res}

        if is_notification:
            return None
        return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")


def serve_stdio(
    repo: str | Path = ".",
    *,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    state_root: str | Path | None = None,
    hmac_key_file: str | Path | None = None,
    manifest: str | Path | None = None,
) -> int:
    """Run the newline-delimited JSON-RPC 2.0 MCP server loop on stdin/stdout."""
    out_stream = stdout if stdout is not None else sys.stdout
    err_stream = stderr if stderr is not None else sys.stderr
    server = RigLockMCPServer(
        repo,
        state_root=state_root,
        hmac_key_file=hmac_key_file,
        manifest=manifest,
    )

    raw_lines: Iterable[str]
    if stdin is not None:
        raw_lines = stdin
    else:
        buf = getattr(sys.stdin, "buffer", None)
        if buf is not None:
            raw_lines = (raw.decode("utf-8", errors="replace") for raw in buf)
        else:
            raw_lines = sys.stdin

    for raw_line in raw_lines:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            err_stream.write(f"riglock mcp: parse error: {exc}\n")
            err_stream.flush()
            error_resp = _jsonrpc_error(None, -32700, f"Parse error: {exc}")
            out_stream.write(json.dumps(error_resp, ensure_ascii=False, separators=(",", ":")) + "\n")
            out_stream.flush()
            continue

        resp = server.handle_request(msg)
        if resp is not None:
            out_stream.write(json.dumps(resp, ensure_ascii=False, separators=(",", ":")) + "\n")
            out_stream.flush()
    return 0
