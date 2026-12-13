# // CHANGED: Task-local provider goldens and conservative model-attribution cases.
import contextlib  # // CHANGED
import io  # // CHANGED
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from riglock.harnesses import token_accountant as accountant


def _jsonl(path: Path, rows: list) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
    return path


def _codex(path: Path, model: str, tokens: int, cache: int, output: int) -> Path:
    return _jsonl(path, [{"type": "turn_context", "payload": {"model": model}},
        {"type": "event_msg", "payload": {"type": "token_count", "info": {
            "total_token_usage": {"input_tokens": tokens, "cached_input_tokens": cache, "output_tokens": output}}}}])


def _grok(root: Path, models: list[str], session: dict | None = None) -> Path:
    _jsonl(root / "chat_history.jsonl", [{"model_id": model} for model in models])
    path = root / "usage.json"
    payload = {"global": {"inputTokens": 999999}, "session": session if session is not None else {
        "inputTokens": 600, "outputTokens": 50, "cachedReadTokens": 150, "totalTokens": 650,
        "modelCalls": 1, "turnCount": 1}}
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


class ModelUsageTests(unittest.TestCase):
    def test_five_models_exact_golden_and_task_directory_deduplication(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            transcript = _jsonl(root / "ag" / "transcript_full.jsonl", [
                {"type": "response", "created_at": "2026-12-13T00:00:00Z", "model": "gemini-4-neon-medium",
                 "input_tokens": 100, "output_tokens": 10, "cache_read_tokens": 30},
                {"type": "response", "created_at": "2026-12-13T00:01:00Z", "model": "gemini-4-hydrogen-high",
                 "input_tokens": 200, "output_tokens": 20, "cache_read_tokens": 50}])
            _codex(root / "rollout-sol.jsonl", "gpt-6.1-sol", 500, 200, 40)
            _codex(root / "rollout-luna.jsonl", "gpt-6-luna", 400, 100, 30)
            grok = _grok(root / "grok", ["grok-4.7-build"])
            with patch.object(accountant, "default_log_dirs", side_effect=AssertionError("global discovery")):
                result = accountant.account_session_logs(log_dirs=[root], session_files=[transcript, transcript, grok])
            expected = {"gemini-4-neon-medium": (100, 10, 30), "gemini-4-hydrogen-high": (200, 20, 50),
                        "gpt-6.1-sol": (300, 40, 200), "gpt-6-luna": (300, 30, 100), "grok-4.7-build": (450, 50, 150)}
            self.assertEqual(result["per_model"], {model: dict(zip(
                ("uncached_input_tokens", "output_tokens", "cache_read_tokens"), values)) for model, values in expected.items()})
            self.assertTrue(result["per_model_complete"])
            self.assertEqual((result["tokens_in"], result["tokens_out"], result["cache_read_tokens"]), (1800, 150, 530))
            self.assertEqual(result["providers"], ["antigravity", "codex", "grok"])
            self.assertEqual(result["source_files_scanned"], 4)

    def test_pi_model_input_excludes_cache_and_missing_field_stays_null(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "pi.jsonl"
            rows = [{"message": {"model": "exact-model", "provider": "provider-name", "usage": {
                "input": 50, "output": 5, "cacheRead": 20}}},
                {"message": {"model": "exact-model", "provider": "provider-name", "usage": {
                    "input": 60, "output": 6, "cacheRead": 25}}}]
            result = accountant.account_session_logs(session_files=[_jsonl(path, rows)])
            self.assertEqual(result["per_model"]["exact-model"]["uncached_input_tokens"], 110)
            self.assertEqual(result["provider"], "provider-name")
            self.assertTrue(result["per_model_complete"])
            del rows[1]["message"]["usage"]["input"]
            result = accountant.account_session_logs(session_files=[_jsonl(path, rows)])
            self.assertIsNone(result["per_model"]["exact-model"]["uncached_input_tokens"])
            self.assertFalse(result["per_model_complete"])

    def test_ambiguous_codex_and_grok_totals_remain_unattributed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            path = _codex(root / "rollout-mixed.jsonl", "model-one", 500, 200, 40)
            with path.open("a") as stream:
                stream.write(json.dumps({"type": "turn_context", "payload": {"model": "model-two"}}) + "\n")
            grok = _grok(root / "grok", ["model-one", "model-two"])
            result = accountant.account_session_logs(session_files=[path, grok])
            self.assertEqual(result["per_model"], {})
            self.assertFalse(result["per_model_complete"])
            self.assertEqual(result["tokens_in"], 1100)

    def test_grok_missing_identity_global_only_and_partial_counts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            path = _grok(root, [])
            result = accountant.account_session_logs(session_files=[path])
            self.assertEqual(result["per_model"], {})
            self.assertEqual(result["tokens_in"], 600)
            path.write_text(json.dumps({"global": {"inputTokens": 999999}}))
            result = accountant.account_session_logs(session_files=[path])
            self.assertFalse(result["per_model_complete"])
            self.assertEqual(result["provider"], "none")
            path = _grok(root, ["real-id"], {"inputTokens": 100, "cachedReadTokens": 200})
            result = accountant.account_session_logs(session_files=[path])
            self.assertIsNone(result["per_model"]["real-id"]["uncached_input_tokens"])
            self.assertIsNone(result["per_model"]["real-id"]["output_tokens"])
            self.assertFalse(result["per_model_complete"])

    def test_shared_and_malformed_records_do_not_gain_model_ownership(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            path = _jsonl(root / "transcript_full.jsonl", [{"type": "response", "shared": True,
                "model": "shared-model", "input_tokens": 10, "cache_read_tokens": 5, "output_tokens": 2}])
            result = accountant.account_session_logs(session_files=[path])
            self.assertEqual(result["per_model"], {})
            self.assertFalse(result["per_model_complete"])
            path.write_text("{\"secret\":\"do-not-echo-credential\"\n")
            result = accountant.account_session_logs(session_files=[path])
            self.assertEqual(result["per_model"], {})
            self.assertNotIn("do-not-echo-credential", json.dumps(result))
            path = _jsonl(root / "pi.jsonl", [{"message": {"model": "m", "usage": {"input": "do-not-echo-credential"}}}])
            result = accountant.account_session_logs(session_files=[path])
            self.assertNotIn("do-not-echo-credential", json.dumps(result))
            self.assertFalse(result["per_model_complete"])

    def test_codex_generic_only_is_not_a_complete_model_total(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            path = _jsonl(root / "rollout-generic.jsonl", [
                {"type": "turn_context", "payload": {"model": "M"}},
                {"message": {"provider": "codex", "usage": {"input_tokens": 100, "output_tokens": 10,
                                                            "cached_input_tokens": 7}}}])
            pi = _jsonl(root / "pi.jsonl", [{"message": {"model": "P", "usage": {
                "input": 1, "output": 2, "cacheRead": 0}}}])
            for files in ([path], [path, pi]):
                result = accountant.account_session_logs(session_files=files)
                self.assertFalse(result["per_model_complete"])
                self.assertNotIn("M", result["per_model"])

    def test_antigravity_unplaced_usage_invalidates_window_totals(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            usage = {"model": "m", "input_tokens": 7, "cache_read_tokens": 9, "output_tokens": 11}
            for missing in ({}, {"created_at": "invalid"}):
                path = _jsonl(Path(td) / "transcript_full.jsonl", [{**usage, **missing},
                    {**usage, "created_at": "2026-12-03T00:01:00Z"}])
                result = accountant.account_session_logs(session_files=[path], since="2026-12-03T00:00:00Z")
                self.assertFalse(result["per_model_complete"])
                self.assertFalse(any(result["completeness"].values()))
                self.assertEqual(result["tokens_in"], 7)

    def test_since_window_codex_and_antigravity_and_unknown_grok_window(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            rows = [{"type": "turn_context", "payload": {"model": "known-model"}, "timestamp": "2026-12-13T00:00:00Z"}]
            for stamp, tokens, cache in [("00:01:00", 100, 40), ("00:03:00", 200, 80)]:
                rows.append({"type": "event_msg", "timestamp": f"2026-12-13T{stamp}Z", "payload": {
                    "type": "token_count", "info": {"total_token_usage": {"input_tokens": tokens,
                    "output_tokens": tokens // 10, "cached_input_tokens": cache}}}})
            path = _jsonl(root / "rollout-window.jsonl", rows)
            result = accountant.account_session_logs(session_files=[path], since="2026-12-13T00:02:00Z")
            self.assertEqual(result["per_model"]["known-model"], {
                "uncached_input_tokens": 60, "output_tokens": 10, "cache_read_tokens": 40})
            self.assertTrue(result["per_model_complete"])
            transcript = _jsonl(root / "transcript_full.jsonl", [
                {"created_at": "2026-12-13T00:01:00Z", "model": "ag", "input_tokens": 20, "output_tokens": 2, "cache_read_tokens": 5},
                {"created_at": "2026-12-13T00:03:00Z", "model": "ag", "input_tokens": 30, "output_tokens": 3, "cache_read_tokens": 6}])
            result = accountant.account_session_logs(session_files=[transcript], since="2026-12-13T00:02:00Z")
            self.assertEqual(result["per_model"]["ag"], {"uncached_input_tokens": 30, "output_tokens": 3, "cache_read_tokens": 6})
            grok = _grok(root / "grok", ["grok-exact"])
            result = accountant.account_session_logs(session_files=[grok], since="2026-12-13T00:02:00Z")
            self.assertEqual(result["per_model"], {})
            self.assertFalse(result["per_model_complete"])

    def test_no_model_names_or_zeroes_are_invented_and_missing_source_is_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            path = _jsonl(root / "pi.jsonl", [{"message": {"usage": {"input": 0, "output": 0, "cacheRead": 0}}}])
            result = accountant.account_session_logs(session_files=[path])
            self.assertEqual(result["per_model"], {})
            self.assertFalse(result["per_model_complete"])
            _jsonl(path, [{"message": {"model": "zero-observed", "usage": {"input": 0, "output": 0, "cacheRead": 0}}}])
            result = accountant.account_session_logs(session_files=[path, root / "missing.jsonl"])
            self.assertEqual(result["per_model"]["zero-observed"]["output_tokens"], 0)
            self.assertFalse(result["per_model_complete"])

    # // CHANGED: Large transcripts must stream rather than allocate the entire file.
    def test_directory_is_not_an_attributed_session_file(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            log = _codex(root / "rollout-sample.jsonl", "model", 12, 3, 5)
            usage = accountant.account_session_logs(session_files=[log, root])
            self.assertFalse(usage["per_model_complete"])
            self.assertEqual(usage["source_files_scanned"], 1)
            self.assertTrue(usage["source_errors"])

    def test_streaming_and_cli_json_with_portable_package_imports(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = _jsonl(Path(td) / "pi.jsonl", [{"message": {"model": "model", "usage": {
                "input": 1, "output": 2, "cacheRead": 3}}}] * 1000)
            with patch.object(Path, "read_text", side_effect=AssertionError("whole transcript read")):
                with contextlib.redirect_stdout(io.StringIO()) as output:
                    status = accountant.main(["--session-file", str(path)])
            result = json.loads(output.getvalue())
            self.assertEqual(status, 0)
            self.assertEqual(result["per_model"]["model"], {
                "uncached_input_tokens": 1000, "output_tokens": 2000, "cache_read_tokens": 3000})
            self.assertTrue(result["per_model_complete"])

    def test_legacy_defaults_do_not_enable_model_attribution_or_grok_discovery(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _jsonl(root / "pi.jsonl", [{"message": {"model": "known", "usage": {"input": 5, "output": 2, "cacheRead": 1}}}])
            (root / "usage.json").write_text(json.dumps({"session": {"inputTokens": 9999}}))
            with patch.object(accountant, "default_log_dirs", return_value=[root]):
                result = accountant.account_session_logs()
            self.assertEqual(result["tokens_in"], 5)
            self.assertEqual(result["source_files_scanned"], 1)
            self.assertEqual(result["per_model"], {})
            self.assertFalse(result["per_model_complete"])

    def test_malformed_codex_counters_never_become_complete_model_zeroes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for value in (-1, 0.5, True):
                path = _codex(root / "rollout-invalid.jsonl", "model", 100, 20, value)
                result = accountant.account_session_logs(session_files=[path])
                self.assertIsNone(result["per_model"]["model"]["output_tokens"])
                self.assertFalse(result["per_model_complete"])

    def test_codex_counter_reset_has_unknown_window_instead_of_fabricated_zero(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rows = [{"type": "turn_context", "payload": {"model": "known-model"}}]
            for minute, value in ((1, 100), (3, 10)):
                rows.append({"type": "event_msg", "timestamp": f"2026-12-13T00:0{minute}:00Z", "payload": {
                    "type": "token_count", "info": {"total_token_usage": {
                        "input_tokens": value, "output_tokens": value, "cached_input_tokens": value}}}})
            path = _jsonl(Path(td) / "rollout-reset.jsonl", rows)
            result = accountant.account_session_logs(session_files=[path], since="2026-12-13T00:02:00Z")
            self.assertEqual(result["tokens_in"], 0)
            self.assertEqual(result["per_model"], {})
            self.assertFalse(result["per_model_complete"])

    def test_unplaced_legacy_usage_is_not_assigned_to_since_window(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            codex = _codex(root / "rollout-missing-time.jsonl", "codex-model", 100, 20, 10)
            pi = _jsonl(root / "pi.jsonl", [{"timestamp": "invalid", "message": {
                "model": "pi-model", "usage": {"input": 100, "output": 10, "cacheRead": 20}}}])
            for path in (codex, pi):
                result = accountant.account_session_logs(session_files=[path], since="2026-12-13T00:02:00Z")
                self.assertEqual(result["tokens_in"], 100)
                self.assertEqual(result["per_model"], {})
                self.assertFalse(result["per_model_complete"])


if __name__ == "__main__":
    unittest.main()
