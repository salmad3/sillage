"""No service, network, installed model or credentials are needed for CI."""

import json
from pathlib import Path
import socket
import sys
import threading
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
import local_model as model

TAG = model.TAGS[1]
LOCAL = dict(details={"format": "gguf"},
             model_info={"general.architecture": "qwen3", "general.parameter_count": 8_200_000_000})
ANSWER = dict(model=TAG, done=True, done_reason="stop",
              message=dict(role="assistant", content='{"check": "process"}'))


class LocalModel(unittest.TestCase):
    def setUp(self):
        self.session = model.Session()
        self.addCleanup(self.session.close)
        client = patch.object(model.http.client, "HTTPConnection")
        self.connection = client.start()
        self.addCleanup(client.stop)
        self.c = self.connection.return_value
        self.response = self.c.getresponse.return_value.__enter__.return_value
        self.response.status = 200

    def serve(self, *values):
        self.response.read.side_effect = [json.dumps(value).encode() for value in values]

    def ask(self):
        return self.session.ask("Pick one", "Case details", {"check": {"type": "string"}}, 40)

    def test_structured_local_only(self):
        self.serve(dict(models=[dict(name="other"), dict(name=TAG)]), LOCAL, ANSWER)
        with patch.dict("os.environ", {"HTTP_PROXY": "http://proxy.invalid", "OLLAMA_HOST": "remote.invalid"}):
            self.assertEqual(self.session.select(), TAG)
            self.assertEqual(self.ask(), {"check": "process"})
        for call in self.connection.call_args_list:
            self.assertEqual(call.args, ("127.0.0.1", 11434))
        calls = [c.args for c in self.c.request.call_args_list]
        self.assertEqual([c[1] for c in calls], ["/api/tags", "/api/show", "/api/chat"])
        body = json.loads(calls[-1][2])
        self.assertFalse(body["think"] or body["stream"])
        self.assertEqual(body["format"]["required"], ["check"])
        self.assertFalse(body["format"]["additionalProperties"])
        self.assertNotIn("tools", body)
        self.assertEqual(body["model"], TAG)
        self.assertLessEqual(body["options"]["num_predict"], 40)

    def test_cloud_aliases_unknown_models_and_wrong_weights_receive_no_facts(self):
        for metadata in ({}, dict(LOCAL, remote_host="https://remote.invalid"),
                         dict(LOCAL, remote_model="cloud"), dict(LOCAL, model_info={}),
                         dict(LOCAL, details={"format": "unknown"})):
            self.serve(dict(models=[dict(name=TAG)]), metadata)
            with self.assertRaises(model.ModelError):
                self.session.select()
        self.serve(dict(models=[dict(name="qwen3:8b-cloud")]))
        with self.assertRaises(model.ModelError):
            self.session.select()
        with self.assertRaises(model.ModelError):
            self.ask()
        self.assertNotIn("Case details", str(self.c.request.call_args_list))

    def test_never_follow_redirects_or_forward_server_errors(self):
        for code in (301, 307, 404, 500):
            self.response.status = code
            with self.assertRaises(model.ModelError) as caught:
                self.session.select()
            self.assertIn(str(caught.exception), (model.MISSING, model.UNAVAILABLE))
        self.assertEqual(self.c.request.call_count, 4)
        self.response.read.assert_not_called()
        self.c.connect.side_effect = ConnectionRefusedError("private message")
        with self.assertRaisesRegex(model.ModelError, "Start Ollama"):
            self.session.select()

    def test_reject_incomplete_oversized_malformed_and_wrong_model_responses(self):
        self.session.model = TAG
        for msg in (dict(ANSWER, done_reason="length"), dict(ANSWER, model="other"),
                    dict(ANSWER, message=dict(ANSWER["message"], tool_calls=["call"])),
                    dict(ANSWER, done=False), dict(ANSWER, error="private"),
                    dict(ANSWER, message=dict(role="assistant", content="{}")),
                    dict(ANSWER, message=dict(role="assistant", content="not json")),
                    dict(ANSWER, message=dict(role="assistant", content='{"check":1,"extra":1}')),
                    [], "x" * 32769):
            self.serve(msg)
            with self.assertRaisesRegex(model.ModelError, "incomplete"):
                self.ask()

    def test_interrupt_io_and_prevent_any_further_disclosure(self):
        self.session.model = TAG
        waiting, closed = threading.Event(), threading.Event()
        sock = self.c.sock = MagicMock()
        sock.shutdown.side_effect = lambda *_: closed.set()

        def blocked_read(limit):
            waiting.set()
            closed.wait(3)
            raise OSError()

        self.response.read.side_effect = blocked_read
        errors = []

        def worker():
            try:
                self.ask()
            except model.ModelError as exc:
                errors.append(str(exc))

        t = threading.Thread(target=worker, daemon=True)
        t.start()
        self.assertTrue(waiting.wait(2))
        self.session.close()
        t.join(2)
        sock.shutdown.assert_called_once_with(socket.SHUT_RDWR)
        self.assertFalse(t.is_alive())
        self.assertEqual(len(errors), 1)
        with self.assertRaises(model.ModelError):
            self.ask()
        self.c.request.assert_called_once()


if __name__ == "__main__":
    unittest.main()
