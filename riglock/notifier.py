"""Cross-platform native desktop notifications (stdlib-only, zero heavy deps)."""

from __future__ import annotations

import ctypes
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from riglock import __version__

AUMID = "RigLock.Desktop.Updater"
PROTOCOL_SCHEME = "riglock"
RELEASE_TAG_BASE = "https://github.com/Wilson1030/RigLock/releases/tag"
_DURATION_RE = re.compile(r"^(\d+)\s*([smhd]?)$", re.IGNORECASE)
_DURATION_UNITS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}

_WINDOWS_PS_TOAST_SCRIPT = (
    "$ErrorActionPreference = 'Stop'\n"
    "[void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]\n"
    "[void][Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]\n"
    "$xml = New-Object Windows.Data.Xml.Dom.XmlDocument\n"
    "$xml.LoadXml($env:RIGLOCK_TOAST_XML)\n"
    "$toast = [Windows.UI.Notifications.ToastNotification]::new($xml)\n"
    "$notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($env:RIGLOCK_TOAST_AUMID)\n"
    "$notifier.Show($toast)\n"
)


def icon_path() -> Path:
    """Return absolute path to the bundled monochrome lock icon asset."""
    return Path(__file__).resolve().parent / "assets" / "riglock-icon.png"


def parse_duration_seconds(value: str | int | float) -> int:
    """Parse a duration string (e.g. '24h', '30m', '2d', '3600s') into positive seconds."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        secs = int(value)
        if secs <= 0:
            raise ValueError(f"Invalid duration '{value}': must be positive")
        return secs
    raw = str(value).strip().lower()
    m = _DURATION_RE.match(raw)
    if not m:
        raise ValueError(
            f"Invalid duration '{value}' (expected positive integer with optional s/m/h/d suffix, e.g. '24h')"
        )
    secs = int(m.group(1)) * _DURATION_UNITS[m.group(2)]
    if secs <= 0:
        raise ValueError(f"Invalid duration '{value}': must be positive")
    return secs


def _windows_locale_is_zh() -> bool:
    if sys.platform != "win32":
        return False
    try:
        buf = ctypes.create_unicode_buffer(85)
        n = ctypes.windll.kernel32.GetUserDefaultLocaleName(buf, len(buf))
        return bool(n > 0 and buf.value.lower().startswith("zh"))
    except Exception:
        return False


def _posix_locale_lang() -> str:
    for var in ("LC_ALL", "LC_MESSAGES", "LANG"):
        val = os.environ.get(var, "").strip().lower()
        if val:
            return "zh" if val.startswith("zh") else "en"
    return "en"


def detect_notify_language(preference: str = "auto") -> str:
    """Resolve notification language ('zh' or 'en') from explicit preference or OS locale."""
    pref = (preference or "auto").strip().lower()
    if pref.startswith("zh"):
        return "zh"
    if pref.startswith("en"):
        return "en"
    if sys.platform == "win32" and _windows_locale_is_zh():
        return "zh"
    return _posix_locale_lang()


def _release_url(latest_version: str) -> str:
    if latest_version:
        return f"{RELEASE_TAG_BASE}/v{latest_version.lstrip('vV')}"
    return "https://github.com/Wilson1030/RigLock/releases"


def _copy_major_available(lang: str, current: str, latest: str, hl: str) -> dict[str, Any]:
    url = _release_url(latest)
    if lang == "zh":
        return {
            "kind": "major_available", "lang": lang,
            "title": f"RigLock {latest} 可用",
            "body": f"包含不兼容改动：{hl}；当前 {current}",
            "update_label": "立即更新", "dismiss_label": "明天再提醒",
            "fallback_hint": "运行 riglock upgrade", "release_url": url,
        }
    return {
        "kind": "major_available", "lang": lang,
        "title": f"RigLock {latest} is available",
        "body": f"{hl}; current {current}",
        "update_label": "Update now", "dismiss_label": "Remind me tomorrow",
        "fallback_hint": "Run riglock upgrade", "release_url": url,
    }


def _copy_minor_installed(lang: str, latest: str, hl: str) -> dict[str, Any]:
    title = f"RigLock 已更新到 {latest}" if lang == "zh" else f"RigLock updated to {latest}"
    return {"kind": "minor_installed", "lang": lang, "title": title, "body": hl, "release_url": _release_url(latest)}


def _copy_major_installed(lang: str, latest: str) -> dict[str, Any]:
    title = f"RigLock 已更新到 {latest}" if lang == "zh" else f"RigLock updated to {latest}"
    body = "托管规则已同步刷新" if lang == "zh" else "Managed rules refreshed"
    return {"kind": "major_installed", "lang": lang, "title": title, "body": body, "release_url": _release_url(latest)}


def _copy_update_failed(lang: str, current: str, latest: str, reason: str) -> dict[str, Any]:
    title = f"RigLock 更新失败，仍在使用 {current}" if lang == "zh" else f"RigLock update failed; still on {current}"
    return {"kind": "update_failed", "lang": lang, "title": title, "body": reason, "release_url": _release_url(latest)}


def build_notification_copy(
    kind: str,
    *,
    current_version: str = __version__,
    latest_version: str = "",
    headline: str = "",
    reason: str = "",
    language: str = "auto",
) -> dict[str, Any]:
    """Return restrained, zero-AI-flavor title/body/buttons for one of the 4 notification cases."""
    lang = detect_notify_language(language)
    hl = headline.strip() or ("见发布说明" if lang == "zh" else "See release notes")
    rsn = reason.strip() or (
        "校验未通过，已自动放弃本次更新" if lang == "zh" else "Verification failed; update discarded"
    )
    builders: dict[str, dict[str, Any]] = {
        "major_available": _copy_major_available(lang, current_version, latest_version, hl),
        "minor_installed": _copy_minor_installed(lang, latest_version, hl),
        "major_installed": _copy_major_installed(lang, latest_version),
        "update_failed": _copy_update_failed(lang, current_version, latest_version, rsn),
    }
    if kind not in builders:
        raise ValueError(f"Unknown notification kind: {kind}")
    return builders[kind]


def _xml_escape(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&apos;")
    )


def register_windows_protocol_and_aumid() -> bool:
    """Register per-user HKCU AUMID and riglock:// protocol handler (no admin required)."""
    if sys.platform != "win32":
        return False
    try:
        import winreg
    except ImportError:
        return False
    try:
        icon = icon_path()
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, rf"Software\Classes\AppUserModelId\{AUMID}", 0, winreg.KEY_WRITE) as key:
            winreg.SetValueEx(key, "DisplayName", 0, winreg.REG_SZ, "RigLock")
            if icon.is_file():
                winreg.SetValueEx(key, "IconUri", 0, winreg.REG_SZ, str(icon))
        proto_root = rf"Software\Classes\{PROTOCOL_SCHEME}"
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, proto_root, 0, winreg.KEY_WRITE) as key:
            winreg.SetValueEx(key, "", 0, winreg.REG_SZ, "URL:RigLock Protocol")
            winreg.SetValueEx(key, "URL Protocol", 0, winreg.REG_SZ, "")
        cmd_val = f'"{sys.executable}" -B -m riglock upgrade --self --from-protocol "%1"'
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, rf"{proto_root}\shell\open\command", 0, winreg.KEY_WRITE) as key:
            winreg.SetValueEx(key, "", 0, winreg.REG_SZ, cmd_val)
        return True
    except OSError:
        return False


def build_windows_toast_xml(copy: dict[str, Any], *, interactive_buttons: bool = False) -> str:
    """Build ToastGeneric XML payload."""
    title = _xml_escape(str(copy["title"]))
    body = _xml_escape(str(copy["body"]))
    icon = icon_path()
    icon_xml = f'<image placement="appLogoOverride" src="{_xml_escape(icon.as_uri())}"/>' if icon.is_file() else ""
    release_url = _xml_escape(str(copy.get("release_url", "")))
    launch_attr = f' launch="{release_url}" activationType="protocol"' if release_url else ""
    actions_xml = ""
    if copy.get("kind") == "major_available" and interactive_buttons:
        update_lbl = _xml_escape(str(copy.get("update_label", "Update now")))
        dismiss_lbl = _xml_escape(str(copy.get("dismiss_label", "Remind me tomorrow")))
        actions_xml = (
            "<actions>"
            f'<action content="{update_lbl}" arguments="riglock://update" activationType="protocol"/>'
            f'<action content="{dismiss_lbl}" arguments="dismiss" activationType="system"/>'
            "</actions>"
        )
    return (
        f"<toast{launch_attr}>"
        '<visual><binding template="ToastGeneric">'
        f"{icon_xml}<text>{title}</text><text>{body}</text>"
        "</binding></visual>"
        f"{actions_xml}</toast>"
    )


def _run_powershell_toast(ps_bin: str, xml_str: str, aumid: str) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "RIGLOCK_TOAST_XML": xml_str, "RIGLOCK_TOAST_AUMID": aumid}
    return subprocess.run(
        [ps_bin, "-NoProfile", "-NonInteractive", "-Command", "-"],
        input=_WINDOWS_PS_TOAST_SCRIPT,
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )


def _windows_toast_result(proc: subprocess.CompletedProcess[str], *, interactive: bool, backend: str = "windows-toast") -> dict[str, Any]:
    if proc.returncode == 0:
        return {"sent": True, "backend": backend, "interactive_buttons": interactive}
    return {"sent": False, "backend": "windows-toast", "reason": (proc.stderr or "").strip() or "toast failed"}


def _send_windows_toast(copy: dict[str, Any]) -> dict[str, Any]:
    """Send Windows toast via powershell.exe (5.1) stdin script with graceful fallback."""
    ps_bin = shutil.which("powershell.exe") or shutil.which("powershell")
    if not ps_bin:
        return {"sent": False, "backend": "none", "reason": "powershell.exe not found"}
    is_major = copy.get("kind") == "major_available"
    registered = register_windows_protocol_and_aumid() if is_major else False
    try:
        proc = _run_powershell_toast(
            ps_bin,
            build_windows_toast_xml(copy, interactive_buttons=registered),
            AUMID if registered else "Windows PowerShell",
        )
        if proc.returncode == 0 or not registered:
            return _windows_toast_result(proc, interactive=registered and is_major)
        proc2 = _run_powershell_toast(ps_bin, build_windows_toast_xml(copy, interactive_buttons=False), "Windows PowerShell")
        return _windows_toast_result(proc2, interactive=False, backend="windows-toast-fallback")
    except Exception as exc:
        return {"sent": False, "backend": "windows-toast", "reason": str(exc)}


def _is_linux_headless() -> bool:
    return not (os.environ.get("DISPLAY", "").strip() or os.environ.get("WAYLAND_DISPLAY", "").strip())


def _build_notify_send_cmd(notify_bin: str, copy: dict[str, Any], *, with_actions: bool) -> list[str]:
    cmd = [notify_bin, "-a", "RigLock"]
    icon = icon_path()
    if icon.is_file():
        cmd.extend(["-i", str(icon)])
    if with_actions:
        cmd.extend([
            "-A", f"update={copy.get('update_label', 'Update now')}",
            "-A", f"later={copy.get('dismiss_label', 'Remind me tomorrow')}",
        ])
        cmd.extend([str(copy["title"]), str(copy["body"])])
    else:
        body = f"{copy['body']} ({copy.get('fallback_hint', 'Run riglock upgrade')})" if copy.get("kind") == "major_available" else str(copy["body"])
        cmd.extend([str(copy["title"]), body])
    return cmd


def _send_linux_notification(copy: dict[str, Any]) -> dict[str, Any]:
    """Send Linux desktop notification via notify-send (no-op when headless)."""
    if _is_linux_headless():
        return {"sent": False, "backend": "headless", "reason": "no DISPLAY or WAYLAND_DISPLAY"}
    notify_bin = shutil.which("notify-send")
    if not notify_bin:
        return {"sent": False, "backend": "none", "reason": "notify-send not found"}
    is_major = copy.get("kind") == "major_available"
    try:
        proc = subprocess.run(_build_notify_send_cmd(notify_bin, copy, with_actions=is_major), capture_output=True, text=True, timeout=15, check=False)
        if proc.returncode != 0 and is_major:
            proc2 = subprocess.run(_build_notify_send_cmd(notify_bin, copy, with_actions=False), capture_output=True, text=True, timeout=5, check=False)
            return {"sent": proc2.returncode == 0, "backend": "notify-send-fallback", "interactive_buttons": False}
        return {"sent": proc.returncode == 0, "backend": "notify-send", "interactive_buttons": is_major, "action": (proc.stdout or "").strip()}
    except subprocess.TimeoutExpired:
        return {"sent": True, "backend": "notify-send", "action": "timeout"}
    except Exception as exc:
        return {"sent": False, "backend": "notify-send", "reason": str(exc)}


def _send_macos_notification(copy: dict[str, Any]) -> dict[str, Any]:
    """Send macOS notification via terminal-notifier if present, else plain osascript notice."""
    tn_bin = shutil.which("terminal-notifier")
    body = f"{copy['body']} ({copy.get('fallback_hint', 'Run riglock upgrade')})" if copy.get("kind") == "major_available" else str(copy["body"])
    if tn_bin:
        cmd = [tn_bin, "-title", str(copy["title"]), "-message", body]
        icon = icon_path()
        if icon.is_file():
            cmd.extend(["-appIcon", str(icon)])
        if copy.get("release_url"):
            cmd.extend(["-open", str(copy["release_url"])])
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False)
            if proc.returncode == 0:
                return {"sent": True, "backend": "terminal-notifier"}
        except Exception:
            pass
    osa_bin = shutil.which("osascript")
    if not osa_bin:
        return {"sent": False, "backend": "none", "reason": "osascript not found"}
    title_esc = str(copy["title"]).replace("\\", "\\\\").replace('"', '\\"')
    body_esc = body.replace("\\", "\\\\").replace('"', '\\"')
    script = f'display notification "{body_esc}" with title "{title_esc}"'
    try:
        proc = subprocess.run([osa_bin, "-e", script], capture_output=True, text=True, timeout=5, check=False)
        return {"sent": proc.returncode == 0, "backend": "osascript", "interactive_buttons": False}
    except Exception as exc:
        return {"sent": False, "backend": "osascript", "reason": str(exc)}


def send_notification(
    kind: str,
    *,
    current_version: str = __version__,
    latest_version: str = "",
    headline: str = "",
    reason: str = "",
    language: str = "auto",
) -> dict[str, Any]:
    """Dispatch a cross-platform native desktop notification safely (never raises)."""
    try:
        copy = build_notification_copy(
            kind,
            current_version=current_version,
            latest_version=latest_version,
            headline=headline,
            reason=reason,
            language=language,
        )
        if sys.platform == "win32":
            return _send_windows_toast(copy)
        if sys.platform == "darwin":
            return _send_macos_notification(copy)
        return _send_linux_notification(copy)
    except Exception as exc:
        return {"sent": False, "backend": "error", "reason": str(exc)}
