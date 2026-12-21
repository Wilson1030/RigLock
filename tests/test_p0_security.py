"""Regression tests for Batch 1 P0 security boundaries."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path
from unittest.mock import patch

from riglock.adapters import (
    _double_quote_escape,
    build_riglock_hook_block,
    contained_owned_path,
    install_host_adapter,
    load_owned_install_state,
)
from riglock.dispatch import (
    DispatchError,
    create_worktree,
    decode_hmac_key,
    ensure_hmac_key,
    sign_record,
    validate_hmac_key,
    verify_record,
)
from riglock.harnesses import git_gate
from riglock.lifecycle import run_uninstall
from riglock.solver import solve_tiers

GATE = str(Path(git_gate.__file__).resolve())
REPO_ROOT = Path(__file__).resolve().parent.parent


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, encoding="utf-8", check=True)
    return proc.stdout.strip()


class AdapterLifecycleContainmentTests(unittest.TestCase):
    def test_uninstall_rejects_outside_and_traversal_owned_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "proj"
            install_host_adapter("generic", root, solve_tiers(["anthropic", "openai"]))
            state_path = root / ".riglock" / "install-state.json"
            victim = base / "victim.txt"
            victim.write_text("keep\n", encoding="utf-8")
            state = json.loads(state_path.read_text(encoding="utf-8"))
            state["owned_files"] += [str(victim), str(root / ".." / "victim.txt"), "../../victim.txt"]
            state_path.write_text(json.dumps(state, indent=2), encoding="utf-8")

            self.assertNotIn(str(victim), load_owned_install_state(state_path, root)["owned_files"])
            result = run_uninstall(target_root=root)
            self.assertTrue(victim.is_file())
            self.assertEqual(victim.read_text(encoding="utf-8"), "keep\n")
            self.assertNotIn(str(victim.resolve()), result["removed_files"])
            self.assertFalse((root / "AGENTS.md").exists())

    def test_contained_owned_path_rejects_symlinks_and_escape(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "root"
            root.mkdir()
            victim = base / "victim.txt"
            victim.write_text("keep\n", encoding="utf-8")
            self.assertIsNone(contained_owned_path(str(victim), root.resolve()))
            self.assertIsNone(contained_owned_path("../victim.txt", root.resolve()))
            self.assertIsNotNone(contained_owned_path(str(root / "owned.txt"), root.resolve()))
            link = root / "link.txt"
            try:
                link.symlink_to(victim)
            except (OSError, NotImplementedError):
                return
            self.assertIsNone(contained_owned_path(str(link), root.resolve()))


def _posix_sh() -> str | None:
    sh_bin = shutil.which("sh")
    if not sh_bin and os.name == "nt":
        git_exec = subprocess.check_output(["git", "--exec-path"], encoding="utf-8").strip()
        sh_bin = str(Path(git_exec).parents[2] / "bin" / "sh.exe")
    return sh_bin if sh_bin and Path(sh_bin).is_file() else None


class HmacEnvelopeTests(unittest.TestCase):
    def test_dispatch_and_git_gate_share_key_derivation_and_envelope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            key_file = Path(tmp) / "secrets" / "hmac.key"
            ensure_hmac_key(key_file)
            key = decode_hmac_key(validate_hmac_key(key_file))
            payload = {"task_id": "t1", "commit_sha": "a" * 40}

            canonical = json.dumps(
                {"kind": "spawn", "payload": payload}, sort_keys=True, separators=(",", ":"),
                ensure_ascii=False, allow_nan=False,
            ).encode("utf-8")
            self.assertEqual(sign_record(payload, key_file=key_file, kind="spawn"),
                             hmac.new(key, canonical, hashlib.sha256).hexdigest())

            signed = git_gate._signed_record(key, "spawn", payload)
            self.assertTrue(verify_record(payload, signed["hmac_sha256"], key_file=key_file, kind="spawn"))
            self.assertFalse(verify_record(payload, signed["hmac_sha256"], key_file=key_file, kind="gate"))
            self.assertEqual(git_gate._verify_record(key, "spawn", signed, key_file, "RULE")["task_id"], "t1")

    @unittest.skipUnless(os.name == "nt", "Windows ACL hardening only applies on Windows")
    def test_windows_key_creation_is_owner_only_and_reuse_warns_when_weakened(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            key_file = Path(tmp) / "secrets" / "hmac.key"
            ensure_hmac_key(key_file)
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                validate_hmac_key(key_file)
            self.assertEqual(caught, [])
            subprocess.run(["icacls", str(key_file), "/grant", "*S-1-1-0:F"], capture_output=True, check=True)
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                validate_hmac_key(key_file)
            self.assertTrue(any("ACL" in str(item.message) for item in caught))


class HookQuotingTests(unittest.TestCase):
    def test_install_and_python_paths_are_shell_quoted(self) -> None:
        sh_bin = _posix_sh()
        hostile_install = Path('/tmp/ri glock $(touch pwn) `x` \'q\' "d"')
        hostile_python = Path('/tmp/py thon $(id) "q" \'s\'')
        with patch.object(sys, "executable", str(hostile_python)), \
                patch("riglock.adapters.PACKAGE_ROOT", hostile_install), \
                patch.object(git_gate, "__file__", str(hostile_install / "git_gate.py")):
            block = build_riglock_hook_block()
            gate_hook = git_gate._expected_pre_commit_bytes().decode("utf-8")

        self.assertIn(shlex.quote(hostile_python.as_posix()), block)
        self.assertIn(f'PYTHONPATH="{_double_quote_escape(hostile_install.as_posix())}', block)
        gate_path = Path(str(hostile_install / "git_gate.py")).resolve().as_posix()
        self.assertIn(shlex.quote(gate_path), gate_hook)
        self.assertNotIn(f'"{hostile_python.as_posix()}"', block)
        if not sh_bin:
            self.skipTest("POSIX shell unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            for name, script in (("riglock_hook", block), ("gate_hook", gate_hook)):
                path = Path(tmp) / name
                path.write_text("#!/bin/sh\n" + script, encoding="utf-8")
                syntax = subprocess.run([sh_bin, "-n", str(path)], capture_output=True, text=True, check=False)
                self.assertEqual(syntax.returncode, 0, syntax.stderr)


class DispatchTaskIdTests(unittest.TestCase):
    def test_create_worktree_rejects_traversal_task_ids(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = base / "repo"
            repo.mkdir()
            _git(repo, "init", "-b", "main")
            _git(repo, "config", "user.name", "Test")
            _git(repo, "config", "user.email", "t@e.com")
            (repo / "README.md").write_text("hi\n", encoding="utf-8")
            _git(repo, "add", "README.md")
            _git(repo, "commit", "-m", "init")
            for bad in ("../escape", "a/b", "a\\b", "..", "a..b", str(base / "abs")):
                with self.assertRaises(DispatchError) as ctx:
                    create_worktree(repo, bad, key_file=base / "secrets" / "hmac.key")
                self.assertEqual(ctx.exception.code, "INVALID_TASK_ID")
            self.assertFalse((base / "escape").exists())
            self.assertFalse((repo / ".riglock_worktrees").exists())


class GitGateHarness(unittest.TestCase):
    def _repo(self, base: Path) -> tuple[Path, dict[str, str]]:
        repo = base / "repo"
        repo.mkdir()
        _git(repo, "init", "-b", "main")
        (repo / "tests").mkdir()
        (repo / "tests" / "test_existing.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
        env = {**os.environ, "RIGLOCK_WORKTREE_ROOT": str(base / "wt"),
               "PED_HMAC_KEY_FILE": str(base / "secrets" / "hmac.key")}
        init = self._gate(repo, env, "init-repo", "--repo", str(repo))
        self.assertEqual(init.returncode, 0, init.stderr)
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "init")
        return repo, env

    def _gate(self, repo: Path, env: dict[str, str], *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run([sys.executable, "-B", GATE, *args], cwd=str(repo), env=env,
                              capture_output=True, text=True, encoding="utf-8", check=False)

    def _commit_file(self, worktree: Path, name: str, content: str) -> str:
        path = worktree / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        _git(worktree, "add", name)
        _git(worktree, "commit", "-m", f"edit {name}")
        return _git(worktree, "rev-parse", "HEAD")


class GitGatePathSafetyTests(GitGateHarness):
    def test_abort_rejects_traversal_absolute_and_tampered_worktree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo, env = self._repo(base)
            victim = base / "victim"
            victim.mkdir()
            keep = victim / "keep.txt"
            keep.write_text("keep\n", encoding="utf-8")
            for bad_task in ("../../../src", str(victim), "a/b", "a..b", ".."):
                proc = self._gate(repo, env, "abort", "--repo", str(repo), "--task", bad_task)
                self.assertNotEqual(proc.returncode, 0, f"task {bad_task!r} must be rejected")
            self.assertTrue(keep.is_file())

            spawned = self._gate(repo, env, "spawn", "--repo", str(repo), "--task", "t1")
            self.assertEqual(spawned.returncode, 0, spawned.stderr)
            active = repo / ".project" / "03_EVIDENCE" / "active" / "t1"
            meta_path = active / "meta.json"
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            worktree = Path(meta["worktree"])
            self.assertTrue(worktree.is_dir())
            meta["worktree"] = str(victim)
            meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
            aborted = self._gate(repo, env, "abort", "--repo", str(repo), "--task", "t1")
            self.assertNotEqual(aborted.returncode, 0)
            self.assertIn("escapes", aborted.stderr)
            self.assertTrue(keep.is_file())
            self.assertTrue(worktree.is_dir())
            self.assertTrue(active.is_dir())


class MergeAuditTests(GitGateHarness):
    def test_oracle_direct_fast_merge_reports_unverified_hmac(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo, env = self._repo(base)
            spawned = self._gate(repo, env, "spawn", "--repo", str(repo), "--task", "t1")
            self.assertEqual(spawned.returncode, 0, spawned.stderr)
            wt = base / "wt" / repo.name / "t1"
            self._commit_file(wt, "app.py", "def f() -> int:\n    return 1\n")
            gated = self._gate(repo, env, "gate", "--repo", str(repo), "--task", "t1", "--requested-mode", "fast")
            self.assertEqual(gated.returncode, 0, gated.stderr)
            merged = self._gate(repo, env, "merge", "--repo", str(repo), "--task", "t1")
            self.assertEqual(merged.returncode, 0, merged.stderr)
            audit = json.loads(merged.stdout)
            self.assertIs(audit["hmac_verified"], False)
            saved = json.loads((Path(audit["evidence_path"]) / "merge_audit.json").read_text(encoding="utf-8"))
            self.assertIs(saved["hmac_verified"], False)

    def test_protected_and_test_edits_require_verifier(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo, env = self._repo(base)
            cases = (
                ("t_prot", "db.py", "VALUE = 1\n"),
                ("t_test", "tests/test_existing.py",
                 "def test_ok():\n    assert True\n\ndef test_extra():\n    assert 'ab'.upper() == 'AB'\n"),
            )
            for task, path, content in cases:
                with self.subTest(task=task):
                    spawned = self._gate(repo, env, "spawn", "--repo", str(repo), "--task", task)
                    self.assertEqual(spawned.returncode, 0, spawned.stderr)
                    self._commit_file(base / "wt" / repo.name / task, path, content)
                    gated = self._gate(repo, env, "gate", "--repo", str(repo), "--task", task,
                                       "--requested-mode", "standard")
                    self.assertEqual(gated.returncode, 0, gated.stderr)
                    head = _git(repo, "rev-parse", "main")
                    merged = self._gate(repo, env, "merge", "--repo", str(repo), "--task", task)
                    self.assertNotEqual(merged.returncode, 0)
                    self.assertIn("VERDICT", merged.stderr)
                    self.assertEqual(_git(repo, "rev-parse", "main"), head)

    def test_verified_verifier_binding_sets_hmac_verified(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo, env = self._repo(base)
            fake = base / "provenance.py"
            fake.write_text(
                "import json, sys\n"
                "args = sys.argv[1:]\n"
                "print(json.dumps({'ok': True, 'result': {'dispatchId': args[args.index('--dispatch') + 1]}}))\n",
                encoding="utf-8",
            )
            spawned = self._gate(repo, env, "spawn", "--repo", str(repo), "--task", "t1",
                                 "--author-dispatch-id", "disp_author")
            self.assertEqual(spawned.returncode, 0, spawned.stderr)
            wt = base / "wt" / repo.name / "t1"
            head = self._commit_file(wt, "app.py", "def f() -> int:\n    return 1\n")
            gated = self._gate(repo, env, "gate", "--repo", str(repo), "--task", "t1", "--requested-mode", "fast")
            self.assertEqual(gated.returncode, 0, gated.stderr)
            verdict = repo / ".project" / "03_EVIDENCE" / "active" / "t1" / "VERDICT.md"
            verdict.write_text(
                f"head_sha: {head}\nverdict: PASS\nauthor_dispatch_id: disp_author\n"
                "verifier_dispatch_id: disp_verifier\n",
                encoding="utf-8",
            )
            bound = self._gate(repo, env, "bind-verifier", "--repo", str(repo), "--task", "t1",
                               "--verifier-dispatch-id", "disp_verifier")
            self.assertEqual(bound.returncode, 0, bound.stderr)
            merged = self._gate(repo, env, "merge", "--repo", str(repo), "--task", "t1",
                                "--verifier-dispatch-id", "disp_verifier",
                                "--provenance-cmd", f"{sys.executable} {fake}")
            self.assertEqual(merged.returncode, 0, merged.stderr)
            audit = json.loads(merged.stdout)
            self.assertIs(audit["hmac_verified"], True)
            self.assertIs(audit["provenance_verified"], True)


class InstallerSupplyChainTests(unittest.TestCase):
    def test_install_sh_verifies_checksum_before_extraction(self) -> None:
        sh_bin = _posix_sh()
        if not sh_bin:
            self.skipTest("POSIX shell unavailable")
        script = (REPO_ROOT / "install.sh").read_text(encoding="utf-8").split("# Check if running")[0]
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            archive = base / "riglock-v0.1.0.tar.gz"
            archive.write_bytes(b"payload\n")
            digest = hashlib.sha256(b"payload\n").hexdigest()
            good = base / "good.txt"
            good.write_text(f"{digest}  riglock-v0.1.0.tar.gz\n", encoding="utf-8")
            bad = base / "bad.txt"
            bad.write_text(f"{'0' * 64}  riglock-v0.1.0.tar.gz\n", encoding="utf-8")
            empty = base / "empty.txt"
            empty.write_text("", encoding="utf-8")

            def _verify(sums: Path) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [sh_bin, "-c", script + f'\nverify_sha256 "{archive}" "{sums}" riglock-v0.1.0.tar.gz\n'],
                    capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
                )

            self.assertEqual(_verify(good).returncode, 0)
            self.assertNotEqual(_verify(bad).returncode, 0)
            self.assertNotEqual(_verify(empty).returncode, 0)

    def test_install_ps1_rejects_unsafe_zip_entries_and_bad_hash(self) -> None:
        ps_bin = shutil.which("pwsh") or shutil.which("powershell")
        if not ps_bin:
            self.skipTest("PowerShell unavailable")
        prefix = (REPO_ROOT / "install.ps1").read_text(encoding="ascii").split("$ScriptDir =")[0]
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            prefix_file = base / "prefix.ps1"
            prefix_file.write_text(prefix, encoding="ascii")
            archive = base / "riglock-v0.1.0.zip"
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("riglock-v0.1.0/init.py", "print('ok')\n")
            good = base / "good.txt"
            good.write_text(f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  riglock-v0.1.0.zip\n", encoding="utf-8")
            bad = base / "bad.txt"
            bad.write_text(f"{'0' * 64}  riglock-v0.1.0.zip\n", encoding="utf-8")

            def _ps(body: str) -> subprocess.CompletedProcess[str]:
                cmd = f". '{prefix_file}'; {body}"
                return subprocess.run([ps_bin, "-NoProfile", "-Command", cmd], capture_output=True,
                                      text=True, encoding="utf-8", errors="replace", check=False)

            def _hash_proc(sums: Path) -> subprocess.CompletedProcess[str]:
                return _ps(f"Assert-RigLockArchiveHash -FilePath '{archive}' -SumsPath '{sums}' -ArchiveName 'riglock-v0.1.0.zip'")

            def _zip_proc(zip_path: Path, dest: Path) -> subprocess.CompletedProcess[str]:
                return _ps(f"Assert-RigLockZipEntries -ZipPath '{zip_path}' -Destination '{dest}'")

            good_hash = _hash_proc(good)
            self.assertEqual(good_hash.returncode, 0, good_hash.stderr)
            self.assertNotEqual(_hash_proc(bad).returncode, 0)
            safe_entries = _zip_proc(archive, base / "extract")
            self.assertEqual(safe_entries.returncode, 0, safe_entries.stderr)
            for i, entry_name in enumerate(("../evil.txt", "..\\evil.txt", "/abs.txt", "riglock-v0.1.0/../../evil.txt")):
                unsafe_zip = base / f"unsafe{i}.zip"
                with zipfile.ZipFile(unsafe_zip, "w") as zf:
                    zf.writestr(entry_name, "boom")
                self.assertNotEqual(_zip_proc(unsafe_zip, base / f"extract{i}").returncode, 0, entry_name)


if __name__ == "__main__":
    unittest.main()
