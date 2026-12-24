"""Zero-dependency Python ANSI Wizard for RigLock (stdlib only, Python 3.10+)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Sequence

from riglock import __version__
from riglock.adapters import (
    SUPPORTED_HOSTS,
    install_git_resources,
    install_host_adapter,
    is_git_repo,
)
from riglock.detect import PROVIDER_BY_KEY, _sanitized_probe_env, detect_environment
from riglock.dispatch import ensure_hmac_key, resolve_hmac_key_file
from riglock.lifecycle import infer_install_context, run_doctor
from riglock.solver import COST_PROFILES, PROVIDER_PRIORITY, TIERS, canonical_hash, solve_tiers

THEMES = ("blue", "purple")
PRESETS = ("auto", "dual", "single", "gate-only")
LANGUAGES: tuple[tuple[str, str], ...] = (
    ("English", "English"),
    ("Chinese (zh-CN)", "Chinese (zh-CN)"),
    ("Follow user", "Follow user"),
)

PROVIDER_LABELS: dict[str, str] = {
    "anthropic": "Anthropic (Claude / claude)",
    "openai": "OpenAI (GPT / codex)",
    "gemini": "Google (Gemini / gemini)",
    "deepseek": "DeepSeek (pi / deepseek)",
    "openrouter": "OpenRouter (opencode)",
    "xai": "xAI (Grok / grok — external research)",
}

CLI_TO_PROVIDER: dict[str, str] = {
    "claude": "anthropic",
    "codex": "openai",
    "gemini": "gemini",
    "antigravity": "gemini",
    "pi": "deepseek",
    "opencode": "openrouter",
    "grok": "xai",
}

HOST_LABELS: dict[str, str] = {
    "orca": "Orca (SOUL.md + dept/ + skills)",
    "claude-code": "Claude Code (CLAUDE.md + .claude/skills)",
    "codex": "Codex CLI (AGENTS.md + .agents/skills)",
    "cursor": "Cursor (.cursor/rules/riglock.mdc)",
    "grok": "xAI Grok (AGENTS.md + .agents/skills)",
    "gemini": "Gemini / Antigravity (AGENTS.md + .agents/skills)",
    "deepseek": "DeepSeek / Pi (AGENTS.md + .agents/skills)",
    "generic": "Generic (AGENTS.md)",
}


def _enable_windows_vt() -> None:
    """Best-effort enablement of ANSI VT100 sequences on Windows consoles."""
    if sys.platform != "win32":
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)
    except Exception:
        pass


def _supports_truecolor() -> bool:
    ct = os.environ.get("COLORTERM", "").lower()
    return ct in ("truecolor", "24bit") or os.environ.get("WT_SESSION") is not None


class ThemePalette:
    """Apple HIG semantic color palette with --no-color / NO_COLOR=1 support."""

    def __init__(self, theme: str = "blue", no_color: bool = False) -> None:
        env_no_color = bool(os.environ.get("NO_COLOR"))
        self.enabled = not (no_color or env_no_color)
        self.theme = theme if theme in THEMES else "blue"
        if self.enabled:
            _enable_windows_vt()
        tc = _supports_truecolor()

        if not self.enabled:
            for attr in ("reset", "bold", "dim", "accent", "accent_bg", "green", "yellow", "red", "gray", "rail", "white"):
                setattr(self, attr, "")
            return

        self.reset = "\x1b[0m"
        self.bold = "\x1b[1m"
        self.dim = "\x1b[2m"
        if self.theme == "purple":
            self.accent = "\x1b[38;2;167;139;250m" if tc else "\x1b[95m"
            self.accent_bg = "\x1b[48;2;139;108;193m\x1b[38;2;10;10;13m" if tc else "\x1b[45m\x1b[97m"
        else:
            self.accent = "\x1b[38;2;10;132;255m" if tc else "\x1b[94m"
            self.accent_bg = "\x1b[48;2;10;132;255m\x1b[38;2;10;10;13m" if tc else "\x1b[44m\x1b[97m"

        self.green = "\x1b[38;2;48;209;88m" if tc else "\x1b[32m"
        self.yellow = "\x1b[38;2;255;159;10m" if tc else "\x1b[33m"
        self.red = "\x1b[38;2;255;69;58m" if tc else "\x1b[31m"
        self.gray = "\x1b[38;2;161;161;166m" if tc else "\x1b[90m"
        self.rail = "\x1b[38;2;99;99;102m" if tc else self.gray
        self.white = "\x1b[38;2;245;245;247m" if tc else "\x1b[97m"

    def paint(self, text: str, *codes: str) -> str:
        if not self.enabled or not codes:
            return text
        return "".join(codes) + text + self.reset


def _read_key() -> str:
    """Read a single keypress on TTY (supports arrows, Space, Enter, Esc)."""
    if sys.platform == "win32":
        import msvcrt

        ch = msvcrt.getwch()
        if ch in ("\x00", "\xe0"):
            ext = msvcrt.getwch()
            return {"H": "UP", "P": "DOWN", "K": "LEFT", "M": "RIGHT"}.get(ext, "")
        if ch in ("\r", "\n"):
            return "ENTER"
        if ch == "\x1b":
            return "ESC"
        if ch == " ":
            return "SPACE"
        if ch == "\x03":
            raise KeyboardInterrupt
        return ch

    import termios
    import tty

    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    try:
        tty.setraw(fd)
        ch = sys.stdin.read(1)
        if ch == "\x1b":
            seq = sys.stdin.read(2)
            if seq == "[A":
                return "UP"
            if seq == "[B":
                return "DOWN"
            return "ESC"
        if ch in ("\r", "\n"):
            return "ENTER"
        if ch == " ":
            return "SPACE"
        if ch == "\x03":
            raise KeyboardInterrupt
        return ch
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


def _is_interactive_tty(assume_yes: bool) -> bool:
    return not assume_yes and sys.stdin.isatty() and sys.stdout.isatty()


def _safe_print(text: str = "") -> None:
    try:
        print(text)
    except UnicodeEncodeError:
        enc = sys.stdout.encoding or "ascii"
        print(text.encode(enc, errors="replace").decode(enc, errors="replace"))


def _confirm_optional(prompt: str) -> bool:
    try:
        return input(f"  {prompt} [y/N] ").strip().lower() in {"y", "yes"}
    except (EOFError, KeyboardInterrupt):
        _safe_print()
        return False


def _install_bitelock() -> None:
    import hashlib
    import subprocess
    import tempfile
    from urllib.request import urlopen

    base = "https://raw.githubusercontent.com/Wilson1030/bitelock/v0.2.1"
    if sys.platform == "win32":
        name, digest = "install.ps1", "4a794640bb05690e3af13c1fab476f4f1174355a229cdf1e5c69825fe2a28a7f"
        shell = ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File"]
    else:
        name, digest = "install.sh", "397de4de4fac8c75c677b36cc140fe40dbe08b49de7ecf9b145c68043dbbd441"
        shell = ["sh"]
    try:
        with urlopen(f"{base}/{name}", timeout=10) as response:
            script = response.read(64 * 1024)
        if hashlib.sha256(script).hexdigest() != digest:
            _safe_print("BiteLock installer checksum mismatch. Continuing with the Python gate.")
            return
        with tempfile.TemporaryDirectory() as tmp:
            installer = Path(tmp) / name
            installer.write_bytes(script)
            subprocess.run([*shell, str(installer)], cwd=tmp, env=_sanitized_probe_env(), check=True, timeout=120)
    except (OSError, subprocess.SubprocessError, KeyboardInterrupt):
        _safe_print("BiteLock installation did not complete. Continuing with the Python gate.")


def _star_riglock() -> None:
    import subprocess

    env = {**os.environ, "GH_PROMPT_DISABLED": "1"}
    for repo in ("Wilson1030/riglock", "Wilson1030/bitelock"):
        try:
            result = subprocess.run(
                ["gh", "api", "--hostname", "github.com", "-X", "PUT", f"/user/starred/{repo}"],
                env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=4,
            )
            if result.returncode == 0:
                continue
        except (OSError, subprocess.SubprocessError):
            pass
        except KeyboardInterrupt:
            return
        _safe_print(f"Star on GitHub: https://github.com/{repo}")


class WizardUI:
    """Left-axis rail renderer matching the locked RigLock visual spec."""

    def __init__(self, palette: ThemePalette, interactive: bool) -> None:
        self.p = palette
        self.interactive = interactive

    def rail(self) -> str:
        return self.p.paint("│", self.p.rail)

    def header(self, subtitle: str = "RigLock Init - Local Only · Zero Telemetry") -> None:
        _safe_print()
        pill = self.p.paint(f" RigLock v{__version__} ", self.p.accent_bg, self.p.bold)
        _safe_print(f"  {pill}  {self.p.paint(subtitle, self.p.gray)}")
        _safe_print(f"  {self.rail()}")

    def step_start(self, step_num: int, total: int, title: str, detail: str = "") -> None:
        glyph = self.p.paint("●", self.p.accent)
        label = self.p.paint(f"Step {step_num}/{total}", self.p.accent, self.p.bold)
        heading = self.p.paint(title, self.p.bold)
        _safe_print(f"  {glyph}  {label}  {heading}")
        if detail:
            _safe_print(f"  {self.rail()}  {self.p.paint(detail, self.p.gray)}")

    def step_done(self, summary: str) -> None:
        glyph = self.p.paint("✓", self.p.green)
        _safe_print(f"  {glyph}  {summary}")
        _safe_print(f"  {self.rail()}")

    def info(self, text: str) -> None:
        _safe_print(f"  {self.rail()}  {text}")

    def warn(self, text: str) -> None:
        glyph = self.p.paint("●", self.p.yellow)
        _safe_print(f"  {self.rail()}  {glyph} {self.p.paint(text, self.p.yellow)}")

    def error(self, text: str) -> None:
        glyph = self.p.paint("●", self.p.red)
        _safe_print(f"  {self.rail()}  {glyph} {self.p.paint(text, self.p.red)}")

    def hint_footer(self, hint: str = "↑↓ Move · Enter Confirm · Esc Back") -> None:
        _safe_print(f"  {self.rail()}  {self.p.paint(hint, self.p.gray)}")

    def outro(self, title: str, next_steps: list[tuple[str, str]]) -> None:
        end_glyph = self.p.paint("└", self.p.green)
        _safe_print(f"  {end_glyph}  {self.p.paint(title, self.p.green, self.p.bold)}")
        _safe_print()
        _safe_print(f"     {self.p.paint('Next steps:', self.p.bold)}")
        for cmd, desc in next_steps:
            _safe_print(f"       {self.p.paint('▸', self.p.accent)} {self.p.paint(cmd, self.p.bold)}  {self.p.paint(desc, self.p.gray)}")
        _safe_print()

    def prompt_text(self, label: str, default: str) -> str:
        if not self.interactive:
            return default
        self.info(f"{label} {self.p.paint(f'[{default}]', self.p.gray)}")
        try:
            raw = input(f"  {self.rail()}  {self.p.paint('▸', self.p.accent)} ").strip()
        except EOFError:
            return default
        return raw or default

    def select_one(self, label: str, options: list[tuple[str, str]], default_index: int = 0) -> tuple[str, bool]:
        """Return (selected_value, went_back)."""
        if not self.interactive:
            return options[default_index][0], False

        idx = max(0, min(default_index, len(options) - 1))
        self.info(self.p.paint(label, self.p.bold))
        self.hint_footer("↑↓ Move · Enter Confirm · Esc Back")

        def _render(first: bool = False) -> None:
            if not first:
                sys.stdout.write(f"\x1b[{len(options)}A")
            for i, (_, text) in enumerate(options):
                sys.stdout.write("\x1b[2K")
                if i == idx:
                    bullet = self.p.paint("◉", self.p.accent)
                    line = self.p.paint(text, self.p.accent, self.p.bold)
                else:
                    bullet = self.p.paint("◯", self.p.gray)
                    line = self.p.paint(text, self.p.gray)
                _safe_print(f"  {self.rail()}    {bullet} {line}")
            sys.stdout.flush()

        _render(first=True)
        while True:
            key = _read_key()
            if key in ("UP", "k"):
                idx = (idx - 1) % len(options)
                _render()
            elif key in ("DOWN", "j"):
                idx = (idx + 1) % len(options)
                _render()
            elif key == "ENTER":
                return options[idx][0], False
            elif key == "ESC":
                return options[idx][0], True

    def select_multi(
        self,
        label: str,
        options: list[tuple[str, str, bool]],
    ) -> tuple[list[str], bool]:
        """Multi-select checklist returning (selected_values, went_back)."""
        selected = [checked for _, _, checked in options]
        if not self.interactive:
            return [val for (val, _, _), on in zip(options, selected) if on], False

        idx = 0
        self.info(self.p.paint(label, self.p.bold))
        self.hint_footer("↑↓ Move · Space Toggle · Enter Confirm · Esc Back")

        def _render(first: bool = False) -> None:
            if not first:
                sys.stdout.write(f"\x1b[{len(options)}A")
            for i, (_, text, _) in enumerate(options):
                sys.stdout.write("\x1b[2K")
                cursor = self.p.paint("▸", self.p.accent) if i == idx else " "
                box = self.p.paint("◉", self.p.green) if selected[i] else self.p.paint("◯", self.p.gray)
                lbl = self.p.paint(text, self.p.bold) if i == idx else text
                _safe_print(f"  {self.rail()}  {cursor} {box} {lbl}")
            sys.stdout.flush()

        _render(first=True)
        while True:
            key = _read_key()
            if key in ("UP", "k"):
                idx = (idx - 1) % len(options)
                _render()
            elif key in ("DOWN", "j"):
                idx = (idx + 1) % len(options)
                _render()
            elif key == "SPACE":
                selected[idx] = not selected[idx]
                _render()
            elif key == "ENTER":
                return [val for (val, _, _), on in zip(options, selected) if on], False
            elif key == "ESC":
                return [val for (val, _, _), on in zip(options, selected) if on], True


def infer_detected_providers(env_info: dict[str, Any]) -> list[str]:
    """Infer confirmed providers from key presence and installed agent CLIs."""
    found: list[str] = []
    for env_var, present in env_info.get("api_keys", {}).items():
        if present and env_var in PROVIDER_BY_KEY:
            p = PROVIDER_BY_KEY[env_var]
            if p not in found:
                found.append(p)
    for cli_name, info in env_info.get("clis", {}).items():
        if info.get("available") and cli_name in CLI_TO_PROVIDER:
            p = CLI_TO_PROVIDER[cli_name]
            if p not in found:
                found.append(p)
    return found


def resolve_preset_providers(preset: str, detected: list[str]) -> list[str]:
    """Resolve provider list for --preset auto|dual|single|gate-only."""
    if preset == "gate-only":
        return []
    if preset == "single":
        return [detected[0]] if detected else ["anthropic"]
    if preset == "dual":
        eng = [p for p in detected if p != "xai"]
        if len(eng) >= 2:
            return eng[:2]
        if len(eng) == 1:
            second = "openai" if eng[0] != "openai" else "anthropic"
            return [eng[0], second]
        return ["anthropic", "openai"]
    return detected


def smart_default_target(host: str, explicit_target: str | None = None) -> Path:
    """Choose a sensible cross-platform target directory."""
    if explicit_target:
        return Path(explicit_target).expanduser().resolve()
    cwd = Path.cwd().resolve()
    if is_git_repo(cwd) or any((cwd / dept / "manifest.json").is_file() for dept in ("dept", ".riglock")):
        return cwd
    if host == "orca":
        return (Path.home() / ".orca" / "bots" / "riglock-coordinator").resolve()
    return cwd


def resolve_wizard_defaults(
    *,
    reconfigure: bool = False,
    preset: str = "auto",
    target_dir: str | None = None,
    host: str | None = None,
    user_language: str | None = None,
    cost_profile: str | None = None,
) -> dict[str, Any]:
    """Centralize init/reconfigure default resolution across Python and Node wizards."""
    env_info = detect_environment(cwd=target_dir)
    detected_hosts = env_info.get("hosts", ["generic"])
    initial_host = host or (detected_hosts[0] if detected_hosts else "generic")
    initial_target = smart_default_target(initial_host, target_dir)

    ctx = infer_install_context(target_root=initial_target, host=host)
    existing = ctx["manifest"]
    state = ctx["state"]

    selected_host = host or str(existing.get("host") or state.get("host") or initial_host)
    if selected_host not in SUPPORTED_HOSTS:
        selected_host = initial_host

    selected_target = str(smart_default_target(selected_host, target_dir))
    selected_lang = user_language or str(existing.get("language_mandate", {}).get("user_facing") or "English")
    existing_cost = str(existing.get("cost_profile") or "")
    selected_cost_profile = (
        cost_profile
        if cost_profile in COST_PROFILES
        else (existing_cost if existing_cost in COST_PROFILES else "balanced")
    )

    detected_providers = infer_detected_providers(env_info)
    if isinstance(existing.get("model_tiers"), dict):
        rank = {p: idx for idx, p in enumerate(PROVIDER_PRIORITY)}
        found_existing = {
            spec.get("provider")
            for spec in existing["model_tiers"].values()
            if isinstance(spec, dict) and spec.get("enabled") and spec.get("provider")
        }
        existing_providers = sorted([p for p in found_existing if p in rank], key=lambda p: rank[p])
        if preset == "auto":
            selected_providers = existing_providers
        else:
            selected_providers = resolve_preset_providers(preset, existing_providers or detected_providers)
    else:
        selected_providers = resolve_preset_providers(preset, detected_providers)

    return {
        "env": env_info,
        "detected_hosts": detected_hosts,
        "host": selected_host,
        "target_dir": selected_target,
        "user_language": selected_lang,
        "cost_profile": selected_cost_profile,
        "providers": selected_providers,
        "reconfigure": reconfigure,
    }


def existing_routing(target_dir: str, host: str | None, solved: dict) -> dict:
    manifest = infer_install_context(target_root=target_dir, host=host)["manifest"]
    tiers = manifest.get("model_tiers")
    if not isinstance(tiers, dict):
        return solved
    active = {tier: spec for tier, spec in tiers.items() if isinstance(spec, dict)}
    author = active.get("TIER_BUILD", {}).get("provider")
    verifier = active.get("TIER_VERIFY", {}).get("provider")
    result = {key: value for key, value in solved.items() if key != "deterministic_hash"}
    result.update(
        mode=manifest.get("solver_mode") or solved["mode"],
        tiers=active,
        tradeoffs=[],
        isolation_contract={**solved["isolation_contract"],
                            "cross_vendor_verification": bool(author and verifier and author != verifier)},
    )
    result["deterministic_hash"] = canonical_hash(result)
    return result


def _render_routing_table(ui: WizardUI, solved: dict[str, Any]) -> None:
    p = ui.p
    mode = solved.get("mode", "gate-only")
    cost = solved.get("cost_profile", "balanced")
    cross = bool(solved.get("isolation_contract", {}).get("cross_vendor_verification", False))

    audit_badge = (
        p.paint("ON (cross-vendor blind audit)", p.green, p.bold)
        if cross
        else p.paint("COLD-START ONLY (same-vendor / gate-only)", p.yellow)
    )
    ui.info(f"Mode: {p.paint(mode, p.bold)}  ·  Cost: {p.paint(cost, p.bold)}  ·  Blind Audit: {audit_badge}")
    ui.info("")
    header = f"{'TIER':<24} {'AGENT':<10} {'MODEL':<28} {'EFFORT':<8}"
    ui.info(p.paint(header, p.gray, p.bold))
    ui.info(p.paint("─" * 72, p.gray))

    for tier in TIERS:
        spec = solved.get("tiers", {}).get(tier, {})
        if not spec.get("enabled"):
            row = f"{tier:<24} {'—':<10} {'0-token gate only':<28} {'—':<8}"
            ui.info(p.paint(row, p.gray))
        else:
            agent = str(spec.get("agent") or "—")
            model = str(spec.get("model") or "—")
            effort = str(spec.get("effort") or "—")
            row = f"{tier:<24} {agent:<10} {model:<28} {effort:<8}"
            ui.info(row)

    for note in solved.get("tradeoffs", []):
        if "pruned" in note.lower() or "unavailable" in note.lower():
            ui.warn(note)
        else:
            ui.info(p.paint(note, p.gray))


def _customize_tiers(ui: WizardUI, solved: dict[str, Any], providers: list[str]) -> dict[str, Any]:
    """Allow interactive tier-by-tier customization of cost profile or model alternatives."""
    cost_opts = [(c, f"Cost profile: {c}") for c in COST_PROFILES]
    cost_choice, back = ui.select_one("Select cost profile:", cost_opts, COST_PROFILES.index(solved.get("cost_profile", "balanced")))
    if not back and cost_choice != solved.get("cost_profile"):
        solved = solve_tiers(providers, cost_profile=cost_choice)

    for tier in TIERS:
        spec = solved["tiers"].get(tier, {})
        if not spec.get("enabled"):
            continue
        alts = [spec["model"], *spec.get("alternatives", [])]
        if len(alts) <= 1:
            continue
        opts = [(m, f"{tier}: {m}" + (" (recommended)" if i == 0 else "")) for i, m in enumerate(alts)]
        chosen, went_back = ui.select_one(f"Model for {tier}:", opts, 0)
        if went_back:
            break
        spec["model"] = chosen
    return solved


def apply_configuration(
    *,
    host: str,
    target_dir: Path | str,
    solved: dict[str, Any],
    user_language: str = "English",
    dry_run: bool = False,
    preserve_manifest: bool = False,
    force: bool = False,
    install_hook: bool = False,
) -> dict[str, Any]:
    """Execute or simulate Step 4 installation (HMAC key check, adapter, optional hook chaining, exclude)."""
    target = Path(target_dir).resolve()
    is_git = is_git_repo(target)
    effective_dept = target / ("dept" if host == "orca" else ".riglock")
    manifest_path = effective_dept / "manifest.json"
    hmac_path = resolve_hmac_key_file()

    if dry_run:
        if is_git and install_hook:
            hook_action = "Chain pre-commit hook via git rev-parse --git-path hooks"
        elif is_git:
            hook_action = "Skip git hook (hook-free mode; run 'riglock check' manually or in CI)"
        else:
            hook_action = "Skip git hook (not a git repo)"
        return {
            "dry_run": True,
            "host": host,
            "target_dir": str(target),
            "is_git_repo": is_git,
            "manifest_path": str(manifest_path),
            "hmac_key_path": str(hmac_path),
            "planned_actions": [
                f"Render {host} templates & skills into {target}",
                hook_action,
                "Add .project/03_EVIDENCE/ to git info/exclude" if is_git else "Skip git exclude",
                f"Ensure HMAC key outside repo at {hmac_path}",
            ],
        }

# Validate the location and existing key before writing adapter files or hooks.
    hmac_res = ensure_hmac_key(hmac_path, repo_root=target if is_git else None)

    adapter_res = install_host_adapter(
        host,
        target,
        solved,
        dept_dir=effective_dept,
        user_language=user_language,
        preserve_manifest=preserve_manifest,
        force=force,
    )

    hook_res = None
    exclude_res = None
    if is_git:
        hook_res, exclude_res = install_git_resources(target, install_hook=install_hook)

    return {
        "dry_run": False,
        "host": host,
        "target_dir": str(target),
        "is_git_repo": is_git,
        "manifest_path": str(manifest_path),
        "hmac_key_path": str(hmac_res),
        "adapter": adapter_res,
        "hook": hook_res,
        "exclude": exclude_res,
    }


def run_wizard(
    *,
    reconfigure: bool = False,
    theme: str = "blue",
    no_color: bool = False,
    assume_yes: bool = False,
    preset: str = "auto",
    dry_run: bool = False,
    target_dir: str | None = None,
    host: str | None = None,
    user_language: str | None = None,
    cost_profile: str | None = None,
    force: bool = False,
    install_hook: bool | None = None,
    json_output: bool = False,
    catalog_options: argparse.Namespace | None = None,
) -> dict[str, Any]:
    """Run the 5-step RigLock setup/reconfigure wizard."""
    palette = ThemePalette(theme=theme, no_color=no_color)
    interactive = _is_interactive_tty(assume_yes) and not json_output
    offer_extras = interactive and not (assume_yes or dry_run or reconfigure or os.environ.get("CI"))
    ui = WizardUI(palette, interactive=interactive)

    defaults = resolve_wizard_defaults(
        reconfigure=reconfigure, preset=preset, target_dir=target_dir,
        host=host, user_language=user_language, cost_profile=cost_profile,
    )
    env_info = defaults["env"]
    detected_hosts = defaults["detected_hosts"]
    selected_host = defaults["host"]
    selected_target = defaults["target_dir"]
    selected_lang = defaults["user_language"]
    selected_cost_profile = defaults["cost_profile"]
    selected_providers = list(defaults["providers"])
    solved = solve_tiers(selected_providers, cost_profile=selected_cost_profile)
    preserve_manifest = preset == "auto" and cost_profile is None
    checked_manifests: set[Path] = set()
    model_options = catalog_options or argparse.Namespace(
        yes=assume_yes, dry_run=dry_run, json=json_output, no_color=no_color,
        no_cache=False, offline=False, catalog=None, catalog_url=None, ttl_hours=24.0)
    if dry_run:
        model_options.no_cache = True

    if not json_output:
        ui.header("RigLock Reconfigure - Local Only · Zero Telemetry" if reconfigure else "RigLock Init - Local Only · Zero Telemetry")

    if interactive and not dry_run and not os.environ.get("CI"):
        from riglock.updater import check_for_update, detect_install_method, run_self_upgrade

        upd_info = check_for_update(current_version=__version__, offline=bool(getattr(model_options, "offline", False)))
        if upd_info.get("update_available") and upd_info.get("latest"):
            latest_ver = str(upd_info["latest"])
            is_major = upd_info.get("tier") == "major"
            label_prefix = "Major update available" if is_major else "Update available"
            upd_choice, _ = ui.select_one(
                f"{label_prefix} ({__version__} -> {latest_ver}):",
                [
                    ("update", f"Update now ({__version__} -> {latest_ver})"),
                    ("skip", "Skip for now"),
                ],
                1,
            )
            if upd_choice == "update":
                method = detect_install_method()
                res = run_self_upgrade(
                    current_version=__version__,
                    install_method=method,
                    accept_major=latest_ver if is_major else None,
                )
                if res.get("status") == "upgraded":
                    ui.info(f"Upgraded to {latest_ver}. Restart riglock to use the new version.")
                elif res.get("message"):
                    ui.warn(str(res["message"]))
                elif res.get("error"):
                    ui.warn(str(res["error"]))

    step = 1
    while step <= 5:
        if step == 1:
            if not json_output:
                ui.step_start(1, 5, "Workspace, Host & Reply Language", "Where RigLock rules and skills will be rendered.")
            if interactive:
                selected_target = ui.prompt_text("Workspace / target directory", selected_target)
                host_opts = [
                    (h, HOST_LABELS[h] + ("  [detected]" if h in detected_hosts and h != "generic" else ""))
                    for h in SUPPORTED_HOSTS
                ]
                h_idx = SUPPORTED_HOSTS.index(selected_host) if selected_host in SUPPORTED_HOSTS else 0
                selected_host, _ = ui.select_one("Host runtime:", host_opts, h_idx)
                lang_opts = [(val, lbl) for val, lbl in LANGUAGES]
                l_idx = next((i for i, (v, _) in enumerate(LANGUAGES) if v == selected_lang), 0)
                selected_lang, went_back = ui.select_one("User-reply language:", lang_opts, l_idx)
                if went_back:
                    continue
            if not json_output:
                ui.step_done(f"Target: {selected_target} · Host: {selected_host} · Language: {selected_lang}")
            step = 2

        elif step == 2:
            manifest = infer_install_context(target_root=selected_target, host=selected_host)["manifest_path"]
            if manifest and manifest not in checked_manifests:
                from riglock.models import startup_check

                startup_check(manifest, model_options)
                checked_manifests.add(manifest)
            if not json_output:
                ui.step_start(2, 5, "Local Environment & Subscription Scan", "100% local · zero telemetry · keys never read")
                git_ver = env_info["tools"]["git"].get("version") or "not found"
                py_ver = env_info["python"].get("version")
                ui.info(f"Python {py_ver} · Git: {git_ver}")
                if env_info["tools"]["bitelock"].get("available"):
                    ui.info(ui.p.paint("BiteLock Rust spine detected (fast-path enabled)", ui.p.green))
                else:
                    ui.info(ui.p.paint("BiteLock not installed (using 0-dep Python spine)", ui.p.gray))

            if interactive:
                checklist = [
                    (p, PROVIDER_LABELS[p], p in selected_providers)
                    for p in PROVIDER_PRIORITY
                ]
                chosen_providers, went_back = ui.select_multi("Confirm available subscriptions / API providers:", checklist)
                if went_back:
                    step = 1
                    continue
                if set(chosen_providers) != set(selected_providers):
                    preserve_manifest = False
                selected_providers = chosen_providers
                solved = solve_tiers(selected_providers, cost_profile=selected_cost_profile)

            if not json_output:
                prov_str = ", ".join(selected_providers) if selected_providers else "none (gate-only)"
                ui.step_done(f"Confirmed providers: {prov_str}")
            step = 3

        elif step == 3:
            if preserve_manifest:
                solved = existing_routing(selected_target, selected_host, solved)
            if not json_output:
                ui.step_start(3, 5, "Deterministic Tier Routing", "Preview of the 8-tier assignment and verification boundary.")
                _render_routing_table(ui, solved)
            if interactive:
                actions = [
                    ("accept", "Accept recommended routing"),
                    ("custom", "Customize tier-by-tier / cost profile"),
                    ("single", "Fold to Single-Vendor"),
                ]
                action, went_back = ui.select_one("Routing decision:", actions, 0)
                if went_back:
                    step = 2
                    continue
                if action == "custom":
                    preserve_manifest = False
                    solved = _customize_tiers(ui, solved, selected_providers)
                elif action == "single":
                    preserve_manifest = False
                    primary = [selected_providers[0]] if selected_providers else ["anthropic"]
                    solved = solve_tiers(primary, cost_profile=selected_cost_profile)
            if not json_output:
                ui.step_done(f"Routing locked ({solved['mode']}, {solved['cost_profile']})")
            step = 4

        elif step == 4:
            if not json_output:
                mode_lbl = "Dry-Run Simulation (no files written)" if dry_run else "Non-Invasive Installation"
                ui.step_start(4, 5, mode_lbl, "Renders host rules, configures Git guardrail mode, sets HMAC boundary.")
            if install_hook is not None:
                effective_install_hook = install_hook
            elif interactive and is_git_repo(Path(selected_target).resolve()):
                hook_opts = [
                    ("manual", "Manual / CI only (Recommended — zero Git hooks touched; run 'riglock check' anytime)"),
                    ("hook", "Opt-in pre-commit hook (Non-invasive chaining; preserves Husky/Lefthook, byte-restored on uninstall)"),
                ]
                hook_choice, went_back = ui.select_one("Git pre-commit guardrail mode:", hook_opts, 0)
                if went_back:
                    step = 3
                    continue
                effective_install_hook = hook_choice == "hook"
            else:
                effective_install_hook = False
            install_res = apply_configuration(
                host=selected_host, target_dir=selected_target, solved=solved,
                user_language=selected_lang, dry_run=dry_run,
                preserve_manifest=preserve_manifest, force=force, install_hook=effective_install_hook,
            )
            if not json_output:
                if dry_run:
                    for act in install_res["planned_actions"]:
                        ui.info(f"[dry-run] {act}")
                    ui.info("[dry-run] No target configuration files modified")
                    ui.step_done("Dry-run complete (no target configuration files modified)")
                else:
                    written = install_res["adapter"]["written_files"]
                    preserved_user = install_res["adapter"].get("preserved_user_files", [])
                    ui.info(f"Rendered {len(written)} managed file(s) for {selected_host}")
                    if preserved_user:
                        ui.warn(f"Preserved {len(preserved_user)} existing user file(s) (pass --force to overwrite)")
                    if install_res["hook"]:
                        ui.info(f"Git pre-commit hook: {install_res['hook']['action']}")
                    elif install_res["is_git_repo"]:
                        ui.info("Git pre-commit hook: hook-free mode (run 'riglock check' manually or in CI)")
                    if install_res["exclude"]:
                        ui.info(f"Git info/exclude: {install_res['exclude']['action']}")
                    ui.info(f"HMAC boundary: {install_res['hmac_key_path']}")
                    ui.step_done("Installation complete")
            step = 5

        elif step == 5:
            if offer_extras and not env_info["tools"]["bitelock"]["available"]:
                if _confirm_optional("Optional: Install BiteLock Rust spine now?"):
                    _install_bitelock()
            if not json_output:
                ui.step_start(5, 5, "Health Check (riglock doctor)", "Verifying Python, Git, hooks, manifest, HMAC key, and spine.")
            target_path = Path(selected_target).resolve()
            manifest_arg = None if dry_run else install_res.get("manifest_path")
            if manifest_arg and not Path(manifest_arg).is_file():
                manifest_arg = None
            doctor_res = run_doctor(
                repo_root=target_path if is_git_repo(target_path) else None,
                manifest_path=manifest_arg,
            )
            if interactive and not reconfigure and not dry_run and not os.environ.get("CI"):
                from riglock.updater import get_config, set_config

                auto_upd_choice, _ = ui.select_one(
                    "Automatic updates for future CLI runs:",
                    [
                        ("on", "Enable auto-update (recommended; opt out anytime via 'riglock config set auto_update false')"),
                        ("off", "Disable auto-update (keep update reminders only)"),
                    ],
                    0 if get_config()["auto_update"] else 1,
                )
                set_config("auto_update", auto_upd_choice == "on")

            if not json_output:
                glyphs = {"ok": ("✓", ui.p.green), "warn": ("●", ui.p.yellow)}
                for chk in doctor_res["checks"]:
                    sym, color = glyphs.get(chk["status"], ("●", ui.p.red))
                    ui.info(f"{ui.p.paint(sym, color)} {chk['name']:<10} {chk['detail']}")
                ui.step_done(f"Doctor status: {doctor_res['status']}")
                if offer_extras and doctor_res["status"] != "fail":
                    if _confirm_optional("Optional: Star Wilson1030/riglock (and BiteLock) on GitHub?"):
                        _star_riglock()
                ui.outro("RigLock is ready." if not dry_run else "RigLock dry-run finished.", [
                    ("riglock check", "Run 0-token staged checks manually or in CI"),
                    ("riglock demo", "Run isolated 0-token gate demo (violation -> block -> fix -> pass)"),
                    ("riglock doctor", "Verify hooks, manifest, HMAC key, and spine health"),
                    ("riglock reconfigure", "Re-run this wizard to update providers or host"),
                ])
            if not json_output and not interactive and not dry_run:
                ui.info("Auto-update is ON (minor/patch only). Disable: riglock config set auto_update false")
            step = 6

    return {
        "status": "fail" if doctor_res.get("status") == "fail" else "ok", "dry_run": dry_run,
        "host": selected_host, "target_dir": selected_target, "user_language": selected_lang,
        "providers": selected_providers, "solved": solved, "install": install_res, "doctor": doctor_res,
    }


def add_wizard_arguments(parser: argparse.ArgumentParser) -> None:
    """Attach shared wizard CLI flags to an argparse parser."""
    parser.add_argument("--theme", choices=THEMES, default="blue", help="UI accent theme (default: blue)")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors")
    parser.add_argument("--yes", "-y", action="store_true", help="Accept defaults non-interactively")
    parser.add_argument("--preset", choices=PRESETS, default="auto", help="Provider preset for non-interactive runs")
    parser.add_argument("--dry-run", action="store_true", help="Preview changes without modifying disk")
    parser.add_argument("--target-dir", default=None, help="Target workspace or repository directory")
    parser.add_argument("--host", choices=SUPPORTED_HOSTS, default=None, help="Target host runtime")
    parser.add_argument("--user-language", "--language", dest="user_language", default=None, help="User-reply language")
    parser.add_argument("--cost-profile", choices=COST_PROFILES, default=None, help="Solver cost profile")
    parser.add_argument("--force", action="store_true", help="Overwrite existing user-owned host files")
    hook_group = parser.add_mutually_exclusive_group()
    hook_group.add_argument("--with-hook", dest="install_hook", action="store_true", default=None,
                            help="Install opt-in pre-commit Git hook (chains existing hooks)")
    hook_group.add_argument("--no-hook", dest="install_hook", action="store_false",
                            help="Skip Git hook installation (default; use 'riglock check' manually or in CI)")
    parser.add_argument("--json", action="store_true", help="Emit JSON result instead of wizard UI")
    from riglock.models import add_catalog_arguments

    add_catalog_arguments(parser)


def main(argv: Sequence[str] | None = None, *, reconfigure: bool = False) -> int:
    from riglock.stdio import configure_utf8_stdio

    configure_utf8_stdio()
    parser = argparse.ArgumentParser(prog="riglock-init", description="RigLock Interactive Setup Wizard")
    add_wizard_arguments(parser)
    args = parser.parse_args(argv)
    result = run_wizard(
        reconfigure=reconfigure,
        theme=args.theme,
        no_color=args.no_color,
        assume_yes=args.yes,
        preset=args.preset,
        dry_run=args.dry_run,
        target_dir=args.target_dir,
        host=args.host,
        user_language=args.user_language,
        cost_profile=args.cost_profile,
        force=args.force,
        install_hook=args.install_hook,
        json_output=args.json,
        catalog_options=args,
    )
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    return 1 if result.get("status") == "fail" or result.get("doctor", {}).get("status") == "fail" else 0
