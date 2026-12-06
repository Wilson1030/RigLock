"""Discover same-family model upgrades without changing tier routing or effort."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.client import HTTPException
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, build_opener

from riglock.detect import _sanitized_probe_env
from riglock.solver import PROVIDER_CATALOG

DEFAULT_TTL_HOURS = 24.0
PROBE_TIMEOUT = 1.0
MAX_CATALOG_BYTES = 1_000_000
MODEL_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,159}\Z")
TIER_ID = re.compile(r"TIER_[A-Z0-9_]{1,60}\Z")
VERSION = re.compile(r"v?([0-9]+(?:\.[0-9]+)*)\Z", re.IGNORECASE)


def model_identity(model: str) -> tuple[str, str, tuple[int, ...]]:
    """Parse release numbers while keeping brand, variant, and vendor namespace."""
    prefix, _, name = model.lower().rpartition("/")
    name = re.sub(r"-(?:20[0-9]{6}|20[0-9]{2}-[0-9]{2}-[0-9]{2})$", "", name)
    tokens = name.split("-")
    versions = [i for i in range(1, len(tokens)) if VERSION.fullmatch(tokens[i])]
    if not versions:
        return prefix, name, ()
    # Accept legacy IDs with separate major and minor tokens in saved manifests.
    if versions == [len(tokens) - 2, len(tokens) - 1] and all(tokens[i].isdigit() for i in versions):
        version = tuple(int(tokens[i]) for i in versions)
    elif len(versions) == 1:
        version = tuple(int(part) for part in tokens[versions[0]].lstrip("v").split("."))
    else:
        return prefix, name, ()
    while len(version) > 1 and version[-1] == 0:
        version = version[:-1]
    family = "-".join(token for i, token in enumerate(tokens) if i not in versions)
    return prefix, family, version


def _object(raw: bytes | str) -> dict:
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        return {}
    return value if isinstance(value, dict) else {}


def _read_catalog(path: Path) -> dict:
    try:
        with path.open("rb") as stream:
            raw = stream.read(MAX_CATALOG_BYTES + 1)
    except OSError:
        return {}
    return _object(raw) if len(raw) <= MAX_CATALOG_BYTES else {}


def _atomic_json(path: Path, payload: dict, mode: int = 0o600) -> None:
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as stream:
        pending = Path(stream.name)
        try:
            json.dump(payload, stream, indent=2, ensure_ascii=False)
            stream.write("\n")
            stream.close()
            pending.chmod(mode)
            pending.replace(path)
        finally:
            pending.unlink(missing_ok=True)


def _state_dir() -> Path:
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local"
    else:
        base = os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache"
    return Path(base) / "riglock" / "models"


def _entries(payload: dict, provider: str, agent: str) -> list:
    result = payload.get("result")
    if isinstance(result, dict):
        matches = result.get("agent") == agent
        return result["models"] if matches and isinstance(result.get("models"), list) else []
    for field, key in (("providers", provider), ("agents", agent)):
        group = payload.get(field)
        if isinstance(group, dict) and isinstance(group.get(key), list):
            return group[key]
    return next((payload[key] for key in (provider, agent) if isinstance(payload.get(key), list)), [])


def _codex_entries() -> list:
    base = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex")
    data = _read_catalog(base / "models_cache.json")
    models = data.get("models")
    if not isinstance(models, list):
        return []
    return [{"id": item.get("slug"), "efforts": item.get("supported_reasoning_levels")}
            for item in models if isinstance(item, dict)]


def _safe_entries(entries: list) -> list:
    safe = []
    for entry in entries:
        model = _candidate(entry, None)
        if not MODEL_ID.fullmatch(model):
            continue
        efforts = entry.get("efforts", entry.get("reasoningEfforts", entry.get("supportedReasoningEfforts"))) if isinstance(entry, dict) else None
        safe.append({"id": model, "efforts": _effort_names(efforts)})
    return safe


def _probe(orca: str, agent: str) -> dict:
    try:
        output = subprocess.run(
            [orca, "agent", "models", "--agent", agent, "--environment", "local", "--json"],
            env=_sanitized_probe_env(), stdin=subprocess.DEVNULL, capture_output=True,
            timeout=PROBE_TIMEOUT, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return {}
    start = output.stdout.find(b"{")
    raw = _object(output.stdout[start:]) if output.returncode == 0 and start >= 0 else {}
    return {agent: _safe_entries(_entries(raw, agent, agent))}


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _fetch_catalog(url: str) -> dict:
    result: dict = {}

    def fetch() -> None:
        try:
            parsed = urlsplit(url)
            if parsed.scheme not in ("https", "http") or not parsed.hostname or parsed.username is not None:
                return
            opener = build_opener(ProxyHandler({}), _NoRedirect())
            with opener.open(url, timeout=PROBE_TIMEOUT) as response:
                raw = response.read(MAX_CATALOG_BYTES + 1)
            if len(raw) <= MAX_CATALOG_BYTES:
                result.update(_object(raw))
        except (OSError, ValueError, HTTPException):
            return

    # A socket timeout alone does not bound DNS or a slow streaming response.
    worker = threading.Thread(target=fetch, daemon=True)
    worker.start()
    worker.join(PROBE_TIMEOUT)
    return {} if worker.is_alive() else result


def _cached_catalog(key: str, options: argparse.Namespace, load) -> dict:
    if options.no_cache:
        return load()
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
    path = _state_dir() / f"{digest}.json"
    cached = _read_catalog(path)
    timestamp = cached.get("checked_at")
    if isinstance(timestamp, (int, float)) and 0 <= time.time() - timestamp < options.ttl_hours * 3600:
        return cached["data"] if isinstance(cached.get("data"), dict) else {}
    data = load()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        _atomic_json(path, {"checked_at": time.time(), "data": data})
    except OSError:
        pass
    return data


def _effort_names(efforts) -> list[str]:
    if not isinstance(efforts, list):
        return []
    values = [item.get("value", item.get("reasoningEffort", item.get("effort"))) if isinstance(item, dict) else item
              for item in efforts]
    return [value for value in values if isinstance(value, str) and re.fullmatch(r"[a-z0-9_-]{1,24}", value)]


def _candidate(entry, effort) -> str:
    if isinstance(entry, str):
        return entry
    if not isinstance(entry, dict):
        return ""
    efforts = entry.get("efforts", entry.get("reasoningEfforts", entry.get("supportedReasoningEfforts")))
    if isinstance(efforts, list) and efforts and effort:
        if effort not in _effort_names(efforts):
            return ""
    model = entry.get("id") or entry.get("model")
    return model if isinstance(model, str) else ""


def _configured_tiers(manifest: dict) -> list[tuple[str, dict, str, str]]:
    tiers = manifest.get("model_tiers")
    if not isinstance(tiers, dict):
        return []
    configured = []
    for tier, spec in tiers.items():
        if not TIER_ID.fullmatch(tier) or not isinstance(spec, dict) or not spec.get("enabled", True):
            continue
        model, provider = spec.get("model"), spec.get("provider")
        if not isinstance(model, str) or not MODEL_ID.fullmatch(model) or not isinstance(provider, str):
            continue
        default_agent = PROVIDER_CATALOG.get(provider, {}).get("agent")
        agent = spec.get("agent") or default_agent or provider
        if isinstance(agent, str) and MODEL_ID.fullmatch(agent):
            configured.append((tier, spec, provider, agent))
    return configured


def _local_catalogs(agents: list[str], options: argparse.Namespace) -> dict[str, list]:
    result = {"codex": _codex_entries()} if "codex" in agents else {}
    if options.offline:
        return result
    command = os.environ.get("ORCA_CLI_COMMAND") or ("orca-ide" if sys.platform.startswith("linux") else "orca")
    executable = shutil.which(command)
    if executable:
        with ThreadPoolExecutor(max_workers=min(len(agents), 8)) as pool:
            catalogs = pool.map(lambda agent: _cached_catalog(
                f"local:v2:{executable}:{agent}", options, lambda: _probe(executable, agent)), agents)
            for agent, catalog in zip(agents, catalogs):
                result[agent] = result.get(agent, []) + _entries(catalog, agent, agent)
    return result


def _public_catalogs(configured: list, options: argparse.Namespace) -> dict:
    if options.offline or not options.catalog_url:
        return {}
    pairs = sorted({(provider, agent) for _, _, provider, agent in configured})
    keys = [json.dumps(pair) for pair in pairs]

    def read_public() -> dict:
        raw = _fetch_catalog(options.catalog_url)
        return {key: _safe_entries(_entries(raw, *pair)) for pair, key in zip(pairs, keys)}

    cached = _cached_catalog(f"url:v2:{options.catalog_url}:{keys}", options, read_public)
    return {pair: cached[key] for pair, key in zip(pairs, keys) if isinstance(cached.get(key), list)}


def collect_updates(manifest: dict, options: argparse.Namespace) -> list[dict]:
    configured = _configured_tiers(manifest)
    if not configured:
        return []
    agents = sorted({agent for _, _, _, agent in configured})
    local = _local_catalogs(agents, options)
    file_data = _read_catalog(Path(options.catalog).expanduser()) if options.catalog else {}
    public = _public_catalogs(configured, options)
    updates = []
    for tier, spec, provider, agent in configured:
        current, effort = spec["model"], spec.get("effort")
        prefix, family, version = model_identity(current)
        best = (version, current)
        for entries in (local.get(agent, []), _entries(file_data, provider, agent), public.get((provider, agent), [])):
            for entry in entries:
                candidate = _candidate(entry, effort)
                if not MODEL_ID.fullmatch(candidate):
                    continue
                other_prefix, other_family, other_version = model_identity(candidate)
                if version and (prefix, family) == (other_prefix, other_family) and other_version > version:
                    best = max(best, (other_version, candidate))
        if best[1] != current:
            updates.append({"tier": tier, "provider": provider, "old": current, "new": best[1], "effort": effort})
    return updates


@contextmanager
def _manifest_lock(path: Path):
    state = _state_dir()
    state.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(os.fsencode(os.path.normcase(path.resolve()))).hexdigest()
    with (state / f"{digest}.lock").open("a+b") as lock:
        if os.name == "nt":
            import msvcrt

            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl

            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        yield


def _apply(path: Path, updates: list[dict]) -> list[str]:
    path = path.resolve()
    with _manifest_lock(path):
        manifest = _object(path.read_bytes())
        current = {tier: (spec, provider) for tier, spec, provider, _ in _configured_tiers(manifest)}
        applied = []
        for update in updates:
            tier = update["tier"]
            spec, provider = current.get(tier, ({}, None))
            if (spec.get("model"), spec.get("effort"), provider) == (update["old"], update["effort"], update["provider"]):
                spec["model"] = update["new"]
                applied.append(tier)
        if applied:
            _atomic_json(path, manifest, stat.S_IMODE(path.stat().st_mode))
        return applied


def _ttl_hours(value: str) -> float:
    hours = float(value)
    if not math.isfinite(hours) or hours < 0:
        raise argparse.ArgumentTypeError("Expected a nonnegative finite number.")
    return hours


def add_catalog_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--offline", action="store_true", help="Use local files only, without invoking provider discovery")
    parser.add_argument("--catalog", help="Local provider model catalog (JSON)")
    parser.add_argument("--catalog-url", help="Optional public catalog URL")
    parser.add_argument("--no-cache", action="store_true", help="Fetch fresh listings without using or writing cache")
    parser.add_argument("--ttl-hours", type=_ttl_hours, default=DEFAULT_TTL_HOURS, help="Cache lifetime in hours (default: 24)")


def _interactive(options: argparse.Namespace, stream) -> bool:
    return (not any(getattr(options, flag, False) for flag in ("yes", "dry_run", "json"))
            and not os.environ.get("CI") and sys.stdin.isatty() and stream.isatty())


def _show(updates: list[dict], stream, color: bool = False) -> None:
    blue, reset = ("\x1b[38;2;10;132;255m", "\x1b[0m") if color else ("", "")
    print(f"{blue}Tier · Current Model -> Available Model{reset}", file=stream)
    for update in updates:
        level = update["effort"]
        effort = f" ({level} preserved)" if isinstance(level, str) and _effort_names([level]) else ""
        print(f"{blue}{update['tier']}{reset} · {update['old']} -> {update['new']}{effort}", file=stream)


def _choose(updates: list[dict], stream) -> list[dict]:
    try:
        print("Apply Model Updates? [a] All / [s] Select / [Enter] Skip: ", end="", file=stream, flush=True)
        choice = input().strip().lower()
        if choice in ("all", "a"):
            return updates
        if choice in ("select", "s"):
            print("Enter Tier Names (Comma-Separated): ", end="", file=stream, flush=True)
            selected = _tier_names(input())
            if selected and selected <= {update["tier"] for update in updates}:
                return [update for update in updates if update["tier"] in selected]
            print("Selection Skipped. Choose Tier Names From the Table.", file=stream)
    except (EOFError, KeyboardInterrupt):
        print(file=stream)
    return []


def _tier_names(value: str) -> set[str]:
    return set(value.replace(",", " ").upper().split())


def startup_check(path: Path | None, options: argparse.Namespace | None = None) -> None:
    if path is None or not path.is_file():
        return
    opts = options or argparse.Namespace(no_cache=False, offline=False, catalog=None,
                                         catalog_url=None, ttl_hours=DEFAULT_TTL_HOURS)
    updates = collect_updates(_read_catalog(path), opts)
    if not updates:
        return
    if not _interactive(opts, sys.stderr) or not sys.stdout.isatty():
        summary = ", ".join(f"{u['tier']} -> {u['new']}" for u in updates)
        print(f"Update available: {summary}. Run 'riglock models update' to apply.", file=sys.stderr)
        return
    _show(updates, sys.stderr, color=not getattr(opts, "no_color", False) and "NO_COLOR" not in os.environ)
    selected = _choose(updates, sys.stderr)
    if selected:
        try:
            applied = _apply(path, selected)
            print(f"Updated Tiers: {', '.join(applied) or 'None (Manifest Changed)'}", file=sys.stderr)
        except OSError:
            print("Model Updates Could Not Be Written.", file=sys.stderr)


def run_model_command(path: Path | None, args: argparse.Namespace) -> int:
    if getattr(args, "startup", False):
        startup_check(path, args)
        return 0
    manifest = _read_catalog(path) if path is not None else {}
    updates = collect_updates(manifest, args)
    if args.model_action == "check":
        if args.json:
            print(json.dumps({"updates": updates}, ensure_ascii=False))
        elif updates:
            _show(updates, sys.stdout)
        else:
            print("No Model Updates Available From the Selected Catalogs.")
        return 0
    names = _tier_names(args.tiers or "")
    manifest_tiers = manifest.get("model_tiers")
    if args.tiers is not None and (not names or (names != {"ALL"} and (
            not isinstance(manifest_tiers, dict) or names - manifest_tiers.keys()))):
        print("Choose Configured Tier Names or 'all'.", file=sys.stderr)
        return 2
    eligible = [u for u in updates if not names or names == {"ALL"} or u["tier"] in names]
    if args.apply or (args.yes and args.tiers):
        selected = eligible
    elif _interactive(args, sys.stdout) and eligible:
        _show(eligible, sys.stdout, color="NO_COLOR" not in os.environ)
        selected = _choose(eligible, sys.stdout)
    else:
        selected = []
    if not selected or path is None:
        message = "Model Updates Skipped." if not eligible or _interactive(args, sys.stdout) else (
            "Update Available. Re-Run Interactively or Use --apply or --yes --tiers <list|all>.")
        print(message)
        return 0
    try:
        applied = _apply(path, selected)
    except OSError:
        print("Model Updates Could Not Be Written.", file=sys.stderr)
        return 1
    print(f"Updated Tiers: {', '.join(applied) or 'None (Manifest Changed)'}")
    return 0
