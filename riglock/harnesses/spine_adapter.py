#!/usr/bin/env python3
"""Pluggable GateSpine adapter for PED v5.0 (PythonSpine / BiteLockSpine).

Detects native Rust `bitelock` binary on PATH or at the default cargo
install path (`~/.cargo/bin/bitelock`), supports
`--spine auto|python|bitelock`, caches probed capability tables, records
`backend`, `spine_backend`, `binary_path`, and `elapsed_ms`, provides a
`--benchmark` mode for live BiteLock vs Python timing, and cleanly falls back to
PythonSpine in `auto` mode when `bitelock` is unavailable or a subcommand is
unsupported.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import re
import shutil
import subprocess
import sys
import time
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

HARNESS_DIR = Path(__file__).resolve().parent
GIT_GATE = HARNESS_DIR / "git_gate.py"
CONTEXT_SLICE = HARNESS_DIR / "context_slice.py"
ARTIFACT_CHECKS = HARNESS_DIR / "artifact_checks.py"
DEFAULT_BITELOCK_EXE = Path.home() / ".cargo" / "bin" / ("bitelock.exe" if sys.platform == "win32" else "bitelock")
_CAPABILITY_CACHE: dict[tuple[str, int, int], set[str]] = {}
_KNOWN_BITELOCK_SUBCMDS = ("init", "gate", "check", "eval", "promote", "doctor")

PYTHON_DISPATCH = {
    "gate": GIT_GATE,
    "spawn": GIT_GATE,
    "merge": GIT_GATE,
    "pre-commit-check": GIT_GATE,
    "hook-sync": GIT_GATE,
    "slice": CONTEXT_SLICE,
    "artifact": ARTIFACT_CHECKS,
}


def detect_bitelock_binary(override: str = "") -> Path | None:
    """Locate bitelock binary via explicit override, PATH, or default release path."""
    if override:
        cand = Path(override)
        return cand.resolve() if cand.is_file() else None
    on_path = shutil.which("bitelock")
    if on_path:
        return Path(on_path)
    if DEFAULT_BITELOCK_EXE.is_file():
        return DEFAULT_BITELOCK_EXE
    return None


class GateSpine:
    """Abstract gate execution spine with timing telemetry."""

    backend: str = "base"

    def run(self, subcmd: str, args: list[str], cwd: Path) -> dict:
        raise NotImplementedError


class PythonSpine(GateSpine):
    """Delegates to local Python PED harnesses and measures elapsed_ms."""

    backend = "python"

    def run(self, subcmd: str, args: list[str], cwd: Path) -> dict:
        t0 = time.perf_counter()
        if subcmd == "pre-commit-check":
            from riglock.harnesses import git_gate

            out_buf, err_buf = io.StringIO(), io.StringIO()
            effective_args = [subcmd, *args] if "--repo" in args else [subcmd, "--repo", str(cwd), *args]
            try:
                with redirect_stdout(out_buf), redirect_stderr(err_buf):
                    exit_code = int(git_gate.main(effective_args))
            except SystemExit as exc:
                exit_code = int(exc.code) if isinstance(exc.code, int) else (0 if exc.code is None else 1)
            return {
                "backend": self.backend,
                "spine_backend": self.backend,
                "binary_path": sys.executable,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "exit_code": exit_code,
                "stdout": out_buf.getvalue(),
                "stderr": err_buf.getvalue(),
                "fallback_used": False,
            }
        if subcmd in ("gate", "spawn", "merge", "hook-sync"):
            cmd = [sys.executable, "-B", str(GIT_GATE), subcmd, *args]
        elif subcmd == "slice":
            cmd = [sys.executable, "-B", str(CONTEXT_SLICE), *args]
        elif subcmd == "artifact":
            cmd = [sys.executable, "-B", str(ARTIFACT_CHECKS), *args]
        else:
            return {
                "backend": self.backend,
                "binary_path": sys.executable,
                "elapsed_ms": 0.0,
                "exit_code": 2,
                "stdout": "",
                "stderr": f"Unsupported subcommand for PythonSpine: {subcmd}",
                "fallback_used": False,
            }
        py_env = {
            **os.environ,
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONUTF8": "1",
            "PYTHONIOENCODING": "utf-8",
        }
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            env=py_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {
            "backend": self.backend,
            "spine_backend": self.backend,
            "binary_path": sys.executable,
            "elapsed_ms": elapsed_ms,
            "exit_code": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
            "fallback_used": False,
        }


class BiteLockSpine(GateSpine):
    """Delegates to native Rust `bitelock` binary when available."""

    backend = "bitelock"

    def __init__(self, binary_path: Path | None = None, supported_subcmds: set[str] | None = None) -> None:
        self.binary_path = binary_path or detect_bitelock_binary()
        self._explicit_subcmds = supported_subcmds
        self._probed_subcmds: set[str] | None = None

    def _cache_key(self) -> tuple[str, int, int] | None:
        if not self.binary_path or not self.binary_path.is_file():
            return None
        try:
            st = self.binary_path.stat()
            return (str(self.binary_path.resolve()), st.st_mtime_ns, st.st_size)
        except OSError:
            return None

    def probe_capabilities(self) -> set[str]:
        """Probe `bitelock --help` for actually supported subcommands and cache non-empty tables."""
        if self._explicit_subcmds is not None:
            return self._explicit_subcmds
        if self._probed_subcmds is not None:
            return self._probed_subcmds
        if not self.binary_path or not self.binary_path.is_file():
            self._probed_subcmds = set()
            return self._probed_subcmds
        key = self._cache_key()
        if key is not None and key in _CAPABILITY_CACHE:
            self._probed_subcmds = set(_CAPABILITY_CACHE[key])
            return self._probed_subcmds
        try:
            proc = subprocess.run([str(self.binary_path), "--help"], capture_output=True, text=True,
                                  encoding="utf-8", errors="replace", timeout=5)
            help_text = (proc.stdout + "\n" + proc.stderr).lower() if proc.returncode == 0 else ""
        except (OSError, subprocess.SubprocessError):
            help_text = ""
        pattern = rf"^[ \t]+({'|'.join(_KNOWN_BITELOCK_SUBCMDS)})[ \t]+"
        found = set(re.findall(pattern, help_text, re.M))
        self._probed_subcmds = found
        if found and key is not None:
            _CAPABILITY_CACHE[key] = set(found)
        return self._probed_subcmds

    def is_available(self, subcmd: str, args: list[str] | None = None) -> bool:
        if not (self.binary_path is not None and self.binary_path.is_file()):
            return False
        translated = _native_command(subcmd, args or [], Path.cwd())
        if translated is None:
            return False
        native_cmd, _ = translated
        return native_cmd[0] in self.probe_capabilities()

    def run(self, subcmd: str, args: list[str], cwd: Path) -> dict:
        translated = _native_command(subcmd, args, cwd)
        error, exit_code = "", 0
        if translated is None:
            error, exit_code = f"Unsupported PED command or flags for BiteLock: {subcmd}", 2
        elif self.binary_path is None or not self.binary_path.is_file():
            error, exit_code = "BiteLock executable unavailable", 127
        else:
            required_cap = translated[0][0]
            if required_cap not in self.probe_capabilities():
                error, exit_code = f"Unsupported BiteLock executable: {required_cap} is unavailable", 2
        if error:
            return {
                "backend": None,
                "spine_backend": None,
                "binary_path": str(self.binary_path) if self.binary_path else "",
                "elapsed_ms": 0.0,
                "exit_code": exit_code,
                "stdout": "",
                "stderr": error,
                "unsupported": exit_code == 2,
                "fallback_used": False,
            }
        command, native_cwd = translated
        t0 = time.perf_counter()
        proc = subprocess.run(
            [str(self.binary_path), *command],
            cwd=str(native_cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {
            "backend": self.backend,
            "spine_backend": self.backend,
            "binary_path": str(self.binary_path),
            "elapsed_ms": elapsed_ms,
            "exit_code": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
            "fallback_used": False,
        }


def _native_command(subcmd: str, args: list[str], cwd: Path) -> tuple[list[str], Path] | None:
    # BiteLock's gate checks a staged/working diff. PED's task gate also runs verification and seals evidence.
    if subcmd == "pre-commit-check":
        native_args = ["gate", "--staged"]
        allowed_flags = ("--repo", "--format")
    elif subcmd == "check":
        native_args = ["check"]
        allowed_flags = ("--repo", "--format", "--staged")
    elif subcmd == "eval":
        native_args = ["eval"]
        allowed_flags = ("--repo", "--target", "--format")
    else:
        return None

    native_cwd = cwd
    tokens = iter(args)
    for token in tokens:
        flag, separator, value = token.partition("=")
        if flag not in allowed_flags:
            return None
        if flag == "--staged" and not separator:
            native_args.append("--staged")
            continue
        if not separator:
            value = next(tokens, "")
        if not value or value.startswith("--"):
            return None
        if flag == "--repo":
            native_cwd = (cwd / value).resolve()
        elif flag == "--target":
            native_args.extend(["--target", str((cwd / value).resolve())])
        elif flag == "--format":
            if value in ("text", "json"):
                native_args.extend(["--format", value])
            else:
                return None
    return native_args, native_cwd


def resolve_spine(mode: str = "auto", subcmd: str = "gate", bitelock_bin: str = "",
                  args: list[str] | None = None) -> tuple[GateSpine, bool]:
    """Select GateSpine based on --spine auto|python|bitelock; returns (spine, fallback_used)."""
    if mode == "python":
        return PythonSpine(), False
    detected = detect_bitelock_binary(bitelock_bin)
    bl = BiteLockSpine(binary_path=detected or (Path(bitelock_bin).resolve() if bitelock_bin else None))
    if mode == "bitelock":
        return bl, False
    if bl.is_available(subcmd, args):
        return bl, False
    return PythonSpine(), True


def run_with_spine(mode: str, subcmd: str, args: list[str], cwd: Path, bitelock_bin: str = "") -> dict:
    """Run the staged guard before accepting an optional native result in auto mode."""
    if mode == "auto" and subcmd == "pre-commit-check":  # CHANGED
        result = PythonSpine().run(subcmd, args, cwd)
        result["fallback_used"] = True
        translated = _native_command(subcmd, args, cwd)
        if result["exit_code"] != 0 or translated is None:
            return result
        _, repo = translated
        if not (repo / ".project" / "RISK_POLICY.json").is_file():
            return result
        spine, fallback = resolve_spine(mode=mode, subcmd=subcmd, bitelock_bin=bitelock_bin, args=args)
        if not fallback:
            try:
                native_result = spine.run(subcmd, args, cwd)
            except OSError:
                return result
            if native_result["exit_code"] == 0:
                return native_result
        return result

    spine, fallback = resolve_spine(mode=mode, subcmd=subcmd, bitelock_bin=bitelock_bin, args=args)
    res = spine.run(subcmd, args, cwd)
    if fallback:
        res["fallback_used"] = True
    return res


def benchmark_spines(repo: Path, bitelock_bin: str = "", iterations: int = 3) -> dict:
    """Run side-by-side timing comparison (BiteLock vs Python) on pre-commit-check."""
    resolved_repo = repo.resolve()
    args = ["--repo", str(resolved_repo), "--format", "json"]
    bl_bin = detect_bitelock_binary(bitelock_bin)
    py_spine = PythonSpine()

    if bl_bin is None:
        bl_spine = None
        bl_available = False
        caps: list[str] = []
    else:
        bl_spine = BiteLockSpine(binary_path=bl_bin)
        bl_available = bl_spine.is_available("pre-commit-check", args)
        caps = sorted(bl_spine.probe_capabilities())

    py_times: list[float] = []
    bl_times: list[float] = []
    python_exits: list[int | None] = []  # CHANGED
    bitelock_exits: list[int | None] = []  # CHANGED

    for _ in range(max(1, iterations)):
        py_result = py_spine.run("pre-commit-check", args, resolved_repo)
        py_times.append(float(py_result["elapsed_ms"]))
        python_exits.append(py_result.get("exit_code"))  # CHANGED
        if bl_available and bl_spine is not None:
            bl_result = bl_spine.run("pre-commit-check", args, resolved_repo)
            bl_times.append(float(bl_result["elapsed_ms"]))
            bitelock_exits.append(bl_result.get("exit_code"))  # CHANGED

    python_ms = round(sum(py_times) / len(py_times), 2)
    bitelock_ms = round(sum(bl_times) / len(bl_times), 2) if bl_times else None
    comparable = (  # CHANGED
        bl_available
        and bitelock_exits == python_exits
        and all(rc == 0 for rc in bitelock_exits)
        and all(rc == 0 for rc in python_exits)
    )
    speedup = round(python_ms / bitelock_ms, 2) if comparable and bitelock_ms and bitelock_ms > 0 else None
    return {
        "operation": "pre-commit-check",
        "repo": str(resolved_repo),
        "iterations": max(1, iterations),
        "bitelock_available": bl_available,
        "bitelock_bin": str(bl_bin) if bl_bin else None,
        "bitelock_binary": str(bl_bin) if bl_bin else None,
        "capabilities": caps,
        "bitelock_ms": bitelock_ms,
        "python_ms": python_ms,
        "comparable": comparable,
        "speedup": speedup,
        "speedup_ratio": speedup,
        "bitelock_exit_code": bitelock_exits[-1] if bitelock_exits else None,  # CHANGED
        "python_exit_code": python_exits[-1],  # CHANGED
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="PED v5.0 GateSpine adapter CLI.")
    ap.add_argument("--spine", choices=["auto", "python", "bitelock"], default="auto", help="Spine backend.")
    ap.add_argument("--bitelock-bin", default="", help="Optional override path to bitelock binary.")
    ap.add_argument("--cwd", default=".", help="Working directory.")
    ap.add_argument("--benchmark", action="store_true", help="Benchmark BiteLock vs Python on pre-commit-check.")
    ap.add_argument("--repo", default=".", help="Repository path for --benchmark.")
    ap.add_argument("--iterations", type=int, default=3, help="Benchmark iterations.")
    ap.add_argument("subcmd", nargs="?", help="Subcommand to run (gate, spawn, merge, pre-commit-check, hook-sync, check, eval, slice, artifact).")
    ap.add_argument("rest", nargs=argparse.REMAINDER, help="Arguments forwarded to the subcommand.")
    args = ap.parse_args()

    if args.benchmark:
        bench = benchmark_spines(Path(args.repo), bitelock_bin=args.bitelock_bin, iterations=args.iterations)
        print(json.dumps(bench, separators=(",", ":"), ensure_ascii=False), flush=True)
        return 0 if bench["comparable"] else 1

    if not args.subcmd:
        ap.error("subcmd is required unless --benchmark is specified")

    res = run_with_spine(args.spine, args.subcmd, args.rest, Path(args.cwd).resolve(), bitelock_bin=args.bitelock_bin)
    print(json.dumps({
        "backend": res["backend"],
        "spine_backend": res.get("spine_backend", res["backend"]),
        "binary_path": res["binary_path"],
        "elapsed_ms": res["elapsed_ms"],
        "exit_code": res["exit_code"],
        "unsupported": res.get("unsupported", False),
        "fallback_used": res["fallback_used"],
    }, separators=(",", ":"), ensure_ascii=False), flush=True)
    if res["stdout"]:
        sys.stdout.write(res["stdout"])
    if res["stderr"]:
        sys.stderr.write(res["stderr"])
    return int(res["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
