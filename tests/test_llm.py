"""Unit tests for hackcell.llm — no live key, no network.

Run from hackcell-v01/:  python3 -m unittest discover -s tests -v
"""

import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hackcell import llm  # noqa: E402


def _groq_ok_response(text="mocked reply"):
    body = json.dumps({
        "choices": [{"message": {"role": "assistant", "content": text}}]
    }).encode("utf-8")
    resp = mock.MagicMock()
    resp.read.return_value = body
    resp.__enter__.return_value = resp
    resp.__exit__.return_value = False
    return resp


class NoKeyTests(unittest.TestCase):
    def test_chat_without_key_raises_honest_error(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(llm.LLMUnavailableError) as ctx:
                llm.chat([{"role": "user", "content": "hi"}])
        self.assertIn("GROQ_API_KEY is not set", str(ctx.exception))
        self.assertIn("offline mode", str(ctx.exception))

    def test_explain_without_key_raises(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(llm.LLMUnavailableError):
                llm.explain_findings([{"title": "open port", "severity": "low"}])

    def test_status_reports_missing_key(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            st = llm.status()
        self.assertFalse(st["groq"])
        self.assertIn("GROQ_API_KEY is not set", st["detail"])


class GroqRequestTests(unittest.TestCase):
    def setUp(self):
        self.env = mock.patch.dict(
            os.environ, {"GROQ_API_KEY": "test-key-abc"}, clear=True)
        self.env.start()

    def tearDown(self):
        self.env.stop()

    def test_request_construction_gpt_oss_default(self):
        captured = {}

        def fake_urlopen(request, timeout=None):
            captured["url"] = request.full_url
            captured["method"] = request.get_method()
            captured["headers"] = dict(request.header_items())
            captured["payload"] = json.loads(request.data.decode("utf-8"))
            return _groq_ok_response("hello from gpt-oss")

        out = llm.chat(
            [{"role": "user", "content": "hello"}],
            urlopen=fake_urlopen,
        )
        self.assertEqual(out, "hello from gpt-oss")
        self.assertEqual(captured["url"], llm.GROQ_CHAT_URL)
        self.assertEqual(captured["method"], "POST")
        self.assertEqual(
            captured["headers"]["Authorization"], "Bearer test-key-abc")
        self.assertEqual(captured["headers"]["Content-type"],
                         "application/json")
        self.assertEqual(captured["payload"]["model"],
                         "openai/gpt-oss-120b")
        self.assertEqual(captured["payload"]["messages"],
                         [{"role": "user", "content": "hello"}])

    def test_qwen_model_id(self):
        captured = {}

        def fake_urlopen(request, timeout=None):
            captured["payload"] = json.loads(request.data.decode("utf-8"))
            return _groq_ok_response("qwen here")

        llm.chat([{"role": "user", "content": "hi"}], model="qwen",
                 urlopen=fake_urlopen)
        self.assertEqual(captured["payload"]["model"],
                         "qwen/qwen3.8-27b")

    def test_http_error_becomes_llm_unavailable(self):
        import urllib.error

        def failing_urlopen(request, timeout=None):
            raise urllib.error.HTTPError(
                request.full_url, 401, "Unauthorized", {}, None)

        with self.assertRaises(llm.LLMUnavailableError) as ctx:
            llm.chat([{"role": "user", "content": "hi"}],
                     urlopen=failing_urlopen)
        self.assertIn("401", str(ctx.exception))

    def test_unknown_model_and_provider(self):
        with self.assertRaises(ValueError):
            llm.chat([{"role": "user", "content": "hi"}], model="gpt-5")
        with self.assertRaises(ValueError):
            llm.chat([{"role": "user", "content": "hi"}], provider="openai")


class GeminiHelperTests(unittest.TestCase):
    def test_helper_invocation_and_output(self):
        captured = {}

        def fake_run(argv, capture_output, text, timeout):
            captured["argv"] = argv
            result = mock.Mock()
            result.returncode = 0
            result.stdout = "gemini says hi\n"
            result.stderr = ""
            return result

        out = llm.chat([{"role": "user", "content": "ping"}],
                       provider="gemini", runner=fake_run)
        self.assertEqual(out, "gemini says hi")
        self.assertEqual(captured["argv"][0], "python3")
        self.assertEqual(captured["argv"][1], str(llm.GEMINI_HELPER))
        self.assertEqual(captured["argv"][2], "generate")
        self.assertIn("user: ping", captured["argv"][3])

    def test_helper_403_becomes_llm_unavailable(self):
        def fake_run(argv, capture_output, text, timeout):
            result = mock.Mock()
            result.returncode = 1
            result.stdout = ""
            result.stderr = ("urllib.error.HTTPError: HTTP Error 403: "
                             "Forbidden")
            return result

        with mock.patch.object(llm, "gemini_helper_exists",
                               return_value=True):
            with self.assertRaises(llm.LLMUnavailableError) as ctx:
                llm.chat([{"role": "user", "content": "ping"}],
                         provider="gemini", runner=fake_run)
        self.assertIn("403", str(ctx.exception))
        self.assertIn("free-tier", str(ctx.exception))


class ExplainFindingsTests(unittest.TestCase):
    def test_prompt_contains_finding_fields_verbatim(self):
        captured = {}

        def fake_groq(messages, model_id, api_key, **kw):
            captured["messages"] = messages
            return "explained"

        with mock.patch.dict(os.environ, {"GROQ_API_KEY": "k"}, clear=True):
            with mock.patch.object(llm, "_groq_chat", fake_groq):
                out = llm.explain_findings([
                    {"title": "Open port 22", "severity": "info",
                     "evidence": "nmap: 22/tcp open ssh"},
                ])
        self.assertEqual(out, "explained")
        user_text = captured["messages"][1]["content"]
        self.assertIn("Open port 22", user_text)
        self.assertIn("nmap: 22/tcp open ssh", user_text)
        self.assertEqual(captured["messages"][0]["content"],
                         llm.EXPLAIN_SYSTEM_PROMPT)

    def test_empty_findings_rejected(self):
        with self.assertRaises(ValueError):
            llm.explain_findings([])


if __name__ == "__main__":
    unittest.main()
