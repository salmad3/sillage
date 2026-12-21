"""Local, cancellable structured generation. No discovery outside loopback."""

import http.client
import json
import socket
import threading

# These are local GGUF tags, never URLs, remote model names or UI input.
TAGS = ("qwen3:8b", "qwen3:8b-q4_K_M")
UNAVAILABLE = "Start Ollama on this computer, then retry."
MISSING = "Install qwen3:8b in Ollama on this computer, then retry."
INVALID = "Ollama returned an incomplete answer. Retry or inspect the evidence directly."


class ModelError(Exception):
    """Only fixed product messages may cross the bridge."""


class Session:
    """One investigation. The owner can interrupt an in-flight read from another thread."""

    def __init__(self):
        self._lock = threading.Lock()
        self._socket = None
        self._closed = False
        self.model = ""

    def close(self):
        with self._lock:
            self._closed = True
            if self._socket:
                try:
                    self._socket.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def _call(self, path, payload=None, limit=32768):
        # http.client neither consults HTTP_PROXY nor follows redirects. The
        # webview cannot supply any part of the endpoint, model or headers.
        client = http.client.HTTPConnection("127.0.0.1", 11434, timeout=3)
        try:
            client.connect()
            with self._lock:
                if self._closed:
                    raise ModelError(INVALID)
                self._socket = client.sock
                self._socket.settimeout(60 if path == "/api/chat" else 5)
            data = None if payload is None else json.dumps(payload, allow_nan=False).encode()
            client.request("GET" if data is None else "POST", path, data,
                           {"Content-Type": "application/json", "Connection": "close"})
            with client.getresponse() as response:
                if response.status != 200:
                    raise ModelError(MISSING if response.status == 404 else UNAVAILABLE)
                raw = response.read(limit + 1)
                if len(raw) > limit:
                    raise ModelError(INVALID)
                reply = json.loads(raw)
                if not isinstance(reply, dict) or "error" in reply:
                    raise ModelError(INVALID)
                return reply
        except (socket.timeout, TimeoutError):
            raise ModelError("The local model timed out. Retry when this computer is less busy.") from None
        except (http.client.HTTPException, OSError):
            raise ModelError(UNAVAILABLE) from None
        except (ValueError, RecursionError):
            raise ModelError(INVALID) from None
        finally:
            with self._lock:
                self._socket = None
            client.close()

    def select(self):
        self.model = ""
        models = self._call("/api/tags", limit=512 * 1024).get("models")
        if not isinstance(models, list):
            raise ModelError(INVALID)
        for tag in TAGS:
            if not any(isinstance(m, dict) and m.get("name") == tag for m in models):
                continue
            # A local tag can alias a remote model. Require local weights and
            # architecture metadata before sending any case facts.
            info = self._call("/api/show", {"model": tag}, limit=2 * 1024 * 1024)
            details, meta = info.get("details"), info.get("model_info")
            if (not info.get("remote_host") and not info.get("remote_model")
                    and isinstance(details, dict) and details.get("format") == "gguf"
                    and isinstance(meta, dict) and meta.get("general.architecture") == "qwen3"
                    and type(meta.get("general.parameter_count")) is int
                    and 7_000_000_000 <= meta["general.parameter_count"] < 9_000_000_000):
                self.model = tag
                return tag
        raise ModelError(MISSING)

    def ask(self, instruction, evidence, properties, budget):
        if not self.model:
            raise ModelError(MISSING)
        schema = dict(type="object", properties=properties, required=list(properties),
                      additionalProperties=False)
        reply = self._call("/api/chat", dict(
            model=self.model, stream=False, think=False, format=schema,
            messages=[dict(role="system", content=instruction), dict(role="user", content=evidence)],
            options=dict(temperature=0, num_ctx=4096, num_predict=budget),
            keep_alive="2m",
        ))
        message = reply.get("message")
        if (reply.get("model") != self.model or reply.get("done") is not True
                or reply.get("done_reason") != "stop" or not isinstance(message, dict)
                or message.get("role") != "assistant" or message.get("tool_calls")
                or not isinstance(message.get("content"), str)):
            raise ModelError(INVALID)
        try:
            obj = json.loads(message["content"])
        except (ValueError, RecursionError):
            raise ModelError(INVALID) from None
        if not isinstance(obj, dict) or obj.keys() != properties.keys():
            raise ModelError(INVALID)
        return obj
