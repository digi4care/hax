"""Reusable multi-vendor loopback HTTP fixture for HAX e2e verification.

This module is test-only. It serves OpenAI chat-completions, OpenAI Responses,
and Anthropic Messages SSE streams plus model catalogs on 127.0.0.1, with
per-credential scenario scripting and request logging. It never contacts the
network.
"""

from __future__ import annotations

import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

DEFAULT_TOOL_PATH = "README.md"
DEFAULT_TEXT_TEMPLATE = "served by {key_label} on {model}"


def _normalize_scenario(scenario: Any) -> dict[str, Any]:
    if isinstance(scenario, str):
        return {"type": scenario}
    if isinstance(scenario, dict):
        return dict(scenario)
    raise TypeError(f"unsupported scenario: {scenario!r}")


class FakeVendors:
    def __init__(
        self,
        routes: Any = None,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        default_scenario: str | dict[str, object] = "ok",
        tool_path: str = DEFAULT_TOOL_PATH,
        text_template: str = DEFAULT_TEXT_TEMPLATE,
        key_labels: dict[str, str] | None = None,
    ) -> None:
        self.host = host
        self._port_requested = port
        self.default_scenario = default_scenario
        self.tool_path = tool_path
        self.text_template = text_template

        # route_id -> config dict
        self.routes: dict[str, dict[str, Any]] = {}
        self._route_order: list[str] = []
        if routes is None:
            routes = {
                "openai": {
                    "dialect": "openai-responses",
                    "models": ["fake-openai-m1", "fake-openai-m2"],
                },
                "anthropic": {
                    "dialect": "anthropic-messages",
                    "models": ["fake-claude-m1", "fake-claude-m2"],
                },
                "vendor": {
                    "dialect": "openai-completions",
                    "models": ["fake-vendor-m1", "fake-vendor-m2"],
                },
            }
        self._add_routes(routes)

        # default route ids for unprefixed forwarded requests
        self.default_openai_route_id = None
        self.default_anthropic_route_id = None
        self.default_chat_route_id = None
        self.default_responses_route_id = None
        for rid in self._route_order:
            d = self.routes[rid]["dialect"]
            if self.default_openai_route_id is None and d in (
                "openai-completions",
                "openai-responses",
            ):
                self.default_openai_route_id = rid
            if self.default_anthropic_route_id is None and d == "anthropic-messages":
                self.default_anthropic_route_id = rid
            if self.default_chat_route_id is None and d == "openai-completions":
                self.default_chat_route_id = rid
            if self.default_responses_route_id is None and d == "openai-responses":
                self.default_responses_route_id = rid
        if self.default_openai_route_id is None and self._route_order:
            self.default_openai_route_id = self._route_order[0]
        if self.default_anthropic_route_id is None and self._route_order:
            # fallback: any route
            self.default_anthropic_route_id = self._route_order[0]
        if self.default_chat_route_id is None:
            self.default_chat_route_id = self.default_openai_route_id
        if self.default_responses_route_id is None:
            self.default_responses_route_id = self.default_openai_route_id

        self._key_to_label: dict[str, str] = dict(key_labels or {})
        self._label_to_key: dict[str, str] = {v: k for k, v in self._key_to_label.items()}
        self._scenarios: dict[str, Any] = {}
        self._scenario_index: dict[str, int] = {}
        self._model_scenarios: dict[str, Any] = {}
        self._model_scenario_index: dict[str, int] = {}
        self._models_status: dict[str | None, int] = {}

        self.requests: list[dict[str, Any]] = []
        self._requests_lock = threading.Lock()

        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._start()

    # ---- route management -------------------------------------------------
    def _add_routes(self, routes: Any) -> None:
        if isinstance(routes, (list, tuple)):
            for item in routes:
                if isinstance(item, str):
                    rid = item
                    cfg = {}
                elif isinstance(item, dict):
                    rid = item.get("id") or item.get("route_id") or item.get("name")
                    cfg = {k: v for k, v in item.items() if k not in ("id", "route_id", "name")}
                else:
                    raise TypeError(f"unsupported route spec: {item!r}")
                self._register_route(rid, cfg)
        elif isinstance(routes, dict):
            for rid, cfg in routes.items():
                self._register_route(rid, dict(cfg or {}))
        else:
            raise TypeError(f"unsupported routes: {routes!r}")

    def _register_route(self, route_id: str, cfg: dict[str, Any]) -> None:
        if route_id is None:
            raise ValueError("route id is required")
        rid = str(route_id)
        prefix = cfg.get("prefix", cfg.get("path"))
        if prefix is None:
            if rid in ("", "root", "default"):
                prefix = ""
            else:
                prefix = "/" + rid
        prefix = str(prefix).rstrip("/")
        # keep root as empty string
        dialect = cfg.get("dialect") or cfg.get("api") or "openai-completions"
        models = list(cfg.get("models") or cfg.get("model_ids") or [])
        if not models:
            models = [f"fake-{rid}-m1", f"fake-{rid}-m2"]
        route = {
            "id": rid,
            "prefix": prefix,
            "dialect": dialect,
            "models": models,
            "model_meta": dict(cfg.get("model_meta") or {}),
            "hosts": list(cfg.get("hosts") or []),
            "default_scenario": cfg.get(
                "default_scenario",
                self.default_scenario if hasattr(self, "default_scenario") else "ok",
            ),
        }
        if rid in self.routes:
            self.routes[rid].update(route)
        else:
            self.routes[rid] = route
            self._route_order.append(rid)

    def _start(self) -> None:
        fixture = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:
                pass

            def do_GET(self) -> None:
                fixture._handle(self, "GET")

            def do_POST(self) -> None:
                fixture._handle(self, "POST")

            def do_OPTIONS(self) -> None:
                fixture._handle(self, "OPTIONS")

        self._server = ThreadingHTTPServer((self.host, self._port_requested), Handler)
        self._server.daemon_threads = True
        # Clients routinely close keep-alive GETs (/models probes) early; suppress socket teardown
        # tracebacks so scenario failures stay legible.
        self._server.handle_error = lambda request, client_address: None
        self._port = self._server.server_port
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    @property
    def port(self) -> int:
        return self._port

    @property
    def base_url(self) -> str:
        # default first route
        rid = self._route_order[0] if self._route_order else "default"
        return self.base_url_for(rid, "")

    def base_url_for(self, route_id: str, suffix: str = "/v1") -> str:
        route = self.routes[route_id]
        prefix = route["prefix"]
        path = prefix
        s = (suffix or "").rstrip("/")
        if s and not path.endswith(s):
            path = path + ("/" + s.lstrip("/") if not path.endswith("/") else s.lstrip("/"))
        if path and not path.startswith("/"):
            path = "/" + path
        return f"http://{self.host}:{self.port}{path}"

    # ---- key / scenario scripting ---------------------------------------
    def register_key(self, raw_key: str, label: str) -> None:
        self._key_to_label[raw_key] = label
        self._label_to_key[label] = raw_key

    def clear_requests(self) -> None:
        with self._requests_lock:
            self.requests.clear()

    def set_scenario(self, target: str, scenario: Any) -> None:
        key = self._label_to_key.get(target, target)
        if key not in self._key_to_label:
            # treat target as both key and label by default
            self._key_to_label[key] = target
        label = self._key_to_label.get(key, target)
        self._key_to_label[key] = label
        self._label_to_key[label] = key
        if isinstance(scenario, list):
            self._scenarios[key] = [_normalize_scenario(s) for s in scenario]
        else:
            self._scenarios[key] = _normalize_scenario(scenario)
        self._scenario_index[key] = 0

    def set_default_scenario(self, scenario: str | dict[str, object]) -> None:
        self.default_scenario = scenario

    def set_model_scenario(self, model: str, scenario: Any) -> None:
        """Key scenarios by exact wire model ID instead of API key (fallback tests)."""
        self._model_scenarios[model] = (
            [_normalize_scenario(s) for s in scenario]
            if isinstance(scenario, list)
            else _normalize_scenario(scenario)
        )
        self._model_scenario_index[model] = 0

    def set_models_status(self, route_id: str | None, status: int | None) -> None:
        """Override HTTP status for GET /models on one route (or all when route_id is None)."""
        if status is None:
            self._models_status.pop(route_id, None)
        else:
            self._models_status[route_id] = status

    @staticmethod
    def _pick_scenario(scenario: Any, indices: dict[str, int], skey: str | None) -> dict[str, Any]:
        if isinstance(scenario, list):
            idx = indices.get(skey, 0)  # type: ignore[arg-type]
            item = scenario[min(idx, len(scenario) - 1)]
            if idx < len(scenario) - 1 and skey is not None:
                indices[skey] = idx + 1
            return _normalize_scenario(item)
        return _normalize_scenario(scenario)

    def _resolve_scenario(self, key: str | None, model: str | None = None) -> dict[str, Any]:
        if model is not None and model in self._model_scenarios:
            return self._pick_scenario(
                self._model_scenarios[model], self._model_scenario_index, model
            )
        if key is None:
            scenario = self.default_scenario
        else:
            scenario = self._scenarios.get(key, self.default_scenario)
        return self._pick_scenario(scenario, self._scenario_index, key)

    # ---- request handling -------------------------------------------------
    def _find_route(self, path: str, headers: dict[str, str]) -> str:
        clean = path.split("?")[0]
        # longest prefix match
        candidates = []
        for rid in self._route_order:
            r = self.routes[rid]
            p = r["prefix"]
            if p == "":
                continue
            if clean == p or clean.startswith(p + "/"):
                candidates.append((len(p), rid))
        if candidates:
            candidates.sort(reverse=True)
            return candidates[0][1]
        # fallback by wire path
        low = clean.lower()
        if low.endswith("/messages"):
            return self.default_anthropic_route_id or self._route_order[0]
        if low.endswith("/responses"):
            return (
                self.default_responses_route_id
                or self.default_openai_route_id
                or self._route_order[0]
            )
        if low.endswith("/chat/completions"):
            return (
                self.default_chat_route_id or self.default_openai_route_id or self._route_order[0]
            )
        if low.endswith("/models"):
            if headers.get("anthropic-version") or headers.get("x-api-key"):
                return self.default_anthropic_route_id or self._route_order[0]
            return self.default_openai_route_id or self._route_order[0]
        # host-based
        host = headers.get("host", "")
        for rid in self._route_order:
            r = self.routes[rid]
            if host and host in r.get("hosts", []):
                return rid
        if self._route_order:
            return self._route_order[0]
        raise RuntimeError("no routes configured")

    def _handle(self, handler: BaseHTTPRequestHandler, method: str) -> None:
        path = handler.path
        headers = {str(k).lower(): v for k, v in handler.headers.items()}
        # read body
        raw_body = b""
        body: Any = {}
        if method == "POST":
            try:
                length = int(headers.get("content-length", "0") or "0")
            except ValueError:
                length = 0
            if length:
                raw_body = handler.rfile.read(length)
            if raw_body:
                try:
                    body = json.loads(raw_body.decode("utf-8"))
                except Exception:
                    body = {"_raw": raw_body.decode("utf-8", "replace")}

        route_id = self._find_route(path, headers)
        route = self.routes[route_id]
        dialect = route["dialect"]

        # extract key
        auth = headers.get("authorization", "")
        bearer = None
        if auth.lower().startswith("bearer "):
            bearer = auth[7:].strip()
        x_api = headers.get("x-api-key")
        key = bearer or x_api
        if key is not None and key not in self._key_to_label:
            # auto label
            label = f"key-{len(self._key_to_label) + 1}"
            self._key_to_label[key] = label
            self._label_to_key[label] = key
        key_label = self._key_to_label.get(key) if key is not None else None

        # record request
        clean_path = path.split("?")[0]
        messages_count = None
        input_count = None
        if isinstance(body, dict):
            if isinstance(body.get("messages"), list):
                messages_count = len(body["messages"])
            if isinstance(body.get("input"), list):
                input_count = len(body["input"])
        model_from_body = body.get("model") if isinstance(body, dict) else None

        entry = {
            "method": method,
            "path": clean_path,
            "route_id": route_id,
            "dialect": dialect,
            "model": model_from_body,
            "key_label": key_label,
            "bearer_present": bool(bearer),
            "bearer_label": self._key_to_label.get(bearer) if bearer else None,
            "x_api_key_present": bool(x_api),
            "x_api_key_label": self._key_to_label.get(x_api) if x_api else None,
            "anthropic_version": headers.get("anthropic-version")
            or headers.get("Anthropic-Version"),
            "messages_count": messages_count,
            "input_count": input_count,
            "body": body,
            "headers": {
                k: v for k, v in headers.items() if k.lower() not in ("authorization", "x-api-key")
            },
        }
        with self._requests_lock:
            self.requests.append(entry)

        # CORS preflight
        if method == "OPTIONS":
            handler.send_response(204)
            handler.send_header("Access-Control-Allow-Origin", "*")
            handler.send_header("Access-Control-Allow-Headers", "*")
            handler.send_header("Access-Control-Allow-Methods", "GET,POST,OPTIONS")
            handler.send_header("Content-Length", "0")
            handler.end_headers()
            return

        # models endpoint
        if method == "GET" and clean_path.endswith("/models"):
            mstatus = self._models_status.get(route_id, self._models_status.get(None, 200))
            if mstatus and mstatus != 200:
                raw_err = json.dumps(
                    {"error": {"message": f"models unavailable ({mstatus})"}}
                ).encode()
                handler.send_response(mstatus)
                handler.send_header("Content-Type", "application/json")
                handler.send_header("Content-Length", str(len(raw_err)))
                handler.end_headers()
                handler.wfile.write(raw_err)
                handler.wfile.flush()
                return
            models = route["models"]
            mm = route.get("model_meta") or {}
            entries = []
            for m in models:
                entry = {
                    "id": m,
                    "object": "model",
                    "type": "model",
                    "display_name": m,
                    "created_at": "2025-01-01T00:00:00Z",
                }
                if isinstance(mm.get(m), dict):
                    entry.update(mm[m])
                entries.append(entry)
            payload = {
                "object": "list",
                "data": entries,
                "has_more": False,
            }
            raw = json.dumps(payload).encode()
            handler.send_response(200)
            handler.send_header("Content-Type", "application/json")
            handler.send_header("Content-Length", str(len(raw)))
            handler.send_header("Access-Control-Allow-Origin", "*")
            handler.end_headers()
            handler.wfile.write(raw)
            handler.wfile.flush()
            return

        if method != "POST":
            handler.send_response(404)
            handler.send_header("Content-Type", "application/json")
            handler.send_header("Access-Control-Allow-Origin", "*")
            body404 = json.dumps({"error": {"message": "not found"}}).encode()
            handler.send_header("Content-Length", str(len(body404)))
            handler.end_headers()
            handler.wfile.write(body404)
            return

        # scenario
        spec = self._resolve_scenario(key, model_from_body)
        stype = str(spec.get("type", "ok")).lower()

        # error statuses
        status_map = {
            "400": 400,
            "401": 401,
            "403": 403,
            "404": 404,
            "429": 429,
            "500": 500,
            "502": 502,
            "503": 503,
        }
        if (
            stype in status_map
            or stype in ("bare-429", "header-quota-429", "body-quota-429")
            or spec.get("status")
        ):
            if stype in ("bare-429", "header-quota-429", "body-quota-429"):
                status = 429
            elif stype in status_map:
                status = status_map[stype]
            else:
                status = int(spec["status"])
            handler.send_response(status)
            if spec.get("retry_after_s") is not None:
                handler.send_header("Retry-After", str(spec["retry_after_s"]))
            if stype == "header-quota-429":
                hname = spec.get(
                    "header", spec.get("header_name", "x-codex-rate-limit-reached-type")
                )
                hval = spec.get("marker", spec.get("header_value", "primary_rate_limit"))
                handler.send_header(hname, hval)
            err_body: dict[str, Any] = {}
            err_body["error"] = {"message": spec.get("message") or f"fake {stype}"}
            if stype == "body-quota-429":
                err_body["error"]["code"] = spec.get("code", "api_key_spend_limit_exceeded")
            if spec.get("code") and stype != "body-quota-429":
                err_body["error"]["code"] = spec["code"]
            raw_err = json.dumps(err_body).encode()
            handler.send_header("Content-Type", "application/json")
            handler.send_header("Content-Length", str(len(raw_err)))
            handler.send_header("Access-Control-Allow-Origin", "*")
            handler.end_headers()
            handler.wfile.write(raw_err)
            handler.wfile.flush()
            return

        if stype in ("slow", "timeout"):
            delay_ms = int(spec.get("delay_ms", spec.get("delay", 10000)))
            time.sleep(delay_ms / 1000.0)
            try:
                handler.send_response(504)
                handler.send_header("Content-Type", "application/json")
                handler.send_header("Access-Control-Allow-Origin", "*")
                b = json.dumps({"error": {"message": "timeout"}}).encode()
                handler.send_header("Content-Length", str(len(b)))
                handler.end_headers()
                handler.wfile.write(b)
                handler.wfile.flush()
            except Exception:
                pass
            return

        if stype == "midstream-before":
            handler.send_response(200)
            handler.send_header("Content-Type", "text/event-stream")
            handler.send_header("Cache-Control", "no-cache")
            handler.send_header("Connection", "close")
            handler.send_header("Access-Control-Allow-Origin", "*")
            handler.end_headers()
            try:
                handler.wfile.flush()
            except Exception:
                pass
            return

        if stype == "raw-sse":
            # Exact OpenAI-completions SSE frames supplied by the test, then connection close
            # (without [DONE]/finish_reason unless "done": True -> clean or midstream drop).
            handler.send_response(200)
            handler.send_header("Content-Type", "text/event-stream")
            handler.send_header("Cache-Control", "no-cache")
            handler.send_header("Connection", "close")
            handler.send_header("Access-Control-Allow-Origin", "*")
            handler.end_headers()
            try:
                for frame in spec.get("frames", []):
                    payload = frame if isinstance(frame, str) else json.dumps(frame)
                    block = f"data: {payload}\n\n"
                    handler.wfile.write(block.encode())
                    handler.wfile.flush()
                if spec.get("done"):
                    handler.wfile.write(b"data: [DONE]\n\n")
                    handler.wfile.flush()
            except Exception:
                pass
            return

        # streaming responses
        handler.send_response(200)
        handler.send_header("Content-Type", "text/event-stream")
        handler.send_header("Cache-Control", "no-cache")
        handler.send_header("Connection", "close")
        handler.send_header("Access-Control-Allow-Origin", "*")
        handler.end_headers()

        model = (
            spec.get("model")
            or model_from_body
            or (route["models"][0] if route["models"] else "fake-model")
        )
        text = spec.get("text")
        if text is None:
            try:
                text = self.text_template.format(
                    key_label=key_label or "", model=model, route_id=route_id
                )
            except Exception:
                text = self.text_template
        tool = spec.get("tool")
        is_tool = (
            stype in ("tool", "tool-call", "tool_call", "read")
            or bool(tool)
            or stype == "tool_call"
        )
        if stype == "ok":
            is_tool = False
        if tool is None and is_tool:
            tool = {"name": "read", "arguments": {"path": spec.get("path", self.tool_path)}}
        tool_map: dict[str, Any] = tool if isinstance(tool, dict) else {}

        midstream_after = stype == "midstream-after" or bool(spec.get("midstream_after"))

        def make_fin(default_reason: str) -> dict[str, Any]:
            fin_obj: dict[str, Any] = {
                "id": "chatcmpl-fake",
                "object": "chat.completion.chunk",
                "model": model,
                "choices": [
                    {
                        "index": 0,
                        "delta": {},
                        "finish_reason": spec.get("finish_reason", default_reason),
                    }
                ],
            }
            if spec.get("in_tokens") is not None:
                out_t = spec.get("out_tokens", 17)
                fin_obj["usage"] = {
                    "prompt_tokens": spec["in_tokens"],
                    "completion_tokens": out_t,
                    "total_tokens": spec["in_tokens"] + out_t,
                }
            return fin_obj

        def write_chat(chunks: list[str]) -> None:
            for c in chunks:
                try:
                    handler.wfile.write((c + "\n").encode() if not c.endswith("\n") else c.encode())
                    # Keep full event frames as passed; otherwise wrap below.
                    handler.wfile.flush()
                except Exception:
                    return

        # Build frames per dialect
        frames: list[str] = []
        if dialect == "openai-completions":
            if is_tool:
                cid = spec.get("call_id", "call_1")
                tname = tool_map.get("name", "read")
                targs = tool_map.get("arguments", {"path": self.tool_path})
                targs_json = json.dumps(targs)
                chunk = {
                    "id": "chatcmpl-fake",
                    "object": "chat.completion.chunk",
                    "model": model,
                    "choices": [
                        {
                            "index": 0,
                            "delta": {
                                "tool_calls": [
                                    {
                                        "index": 0,
                                        "id": cid,
                                        "type": "function",
                                        "function": {"name": tname, "arguments": targs_json},
                                    }
                                ]
                            },
                            "finish_reason": None,
                        }
                    ],
                }
                frames.append("data: " + json.dumps(chunk))
                frames.append("data: " + json.dumps(make_fin("tool_calls")))
            else:
                if spec.get("reasoning"):
                    rchunk = {
                        "id": "chatcmpl-fake",
                        "object": "chat.completion.chunk",
                        "model": model,
                        "choices": [
                            {
                                "index": 0,
                                "delta": {
                                    spec.get("reasoning_field", "reasoning"): spec["reasoning"]
                                },
                                "finish_reason": None,
                            }
                        ],
                    }
                    frames.append("data: " + json.dumps(rchunk))
                if text:
                    chunk = {
                        "id": "chatcmpl-fake",
                        "object": "chat.completion.chunk",
                        "model": model,
                        "choices": [
                            {"index": 0, "delta": {"content": text}, "finish_reason": None}
                        ],
                    }
                    frames.append("data: " + json.dumps(chunk))
                frames.append("data: " + json.dumps(make_fin("stop")))
            frames.append("data: [DONE]")
        elif dialect == "openai-responses":
            if is_tool:
                cid = spec.get("call_id", "call_1")
                item_id = spec.get("item_id", "fc_1")
                tname = tool_map.get("name", "read")
                targs = tool_map.get("arguments", {"path": self.tool_path})
                targs_json = json.dumps(targs)
                frames.append("event: response.output_item.added")
                frames.append(
                    "data: "
                    + json.dumps(
                        {
                            "type": "response.output_item.added",
                            "output_index": 0,
                            "item": {
                                "type": "function_call",
                                "id": item_id,
                                "call_id": cid,
                                "name": tname,
                                "arguments": "",
                            },
                        }
                    )
                )
                frames.append("event: response.function_call_arguments.delta")
                frames.append(
                    "data: "
                    + json.dumps(
                        {
                            "type": "response.function_call_arguments.delta",
                            "item_id": item_id,
                            "output_index": 0,
                            "delta": targs_json,
                        }
                    )
                )
                frames.append("event: response.output_item.done")
                frames.append(
                    "data: "
                    + json.dumps(
                        {
                            "type": "response.output_item.done",
                            "output_index": 0,
                            "item": {
                                "type": "function_call",
                                "id": item_id,
                                "call_id": cid,
                                "name": tname,
                                "arguments": targs_json,
                            },
                        }
                    )
                )
            else:
                frames.append("event: response.output_text.delta")
                frames.append(
                    "data: " + json.dumps({"type": "response.output_text.delta", "delta": text})
                )
            frames.append("event: response.completed")
            frames.append(
                "data: "
                + json.dumps(
                    {
                        "type": "response.completed",
                        "response": {
                            "id": "resp_fake",
                            "model": model,
                            "usage": {"input_tokens": 1, "output_tokens": 1},
                        },
                    }
                )
            )
        else:  # anthropic-messages
            msg_id = "msg_fake"
            if is_tool:
                cid = spec.get("call_id", "toolu_1")
                tname = tool_map.get("name", "read")
                targs = tool_map.get("arguments", {"path": self.tool_path})
                targs_json = json.dumps(targs)
                frames.append("event: message_start")
                frames.append(
                    "data: "
                    + json.dumps(
                        {
                            "type": "message_start",
                            "message": {
                                "id": msg_id,
                                "type": "message",
                                "role": "assistant",
                                "content": [],
                                "model": model,
                                "usage": {"input_tokens": 1, "output_tokens": 0},
                            },
                        }
                    )
                )
                frames.append("event: content_block_start")
                frames.append(
                    "data: "
                    + json.dumps(
                        {
                            "type": "content_block_start",
                            "index": 0,
                            "content_block": {
                                "type": "tool_use",
                                "id": cid,
                                "name": tname,
                                "input": {},
                            },
                        }
                    )
                )
                frames.append("event: content_block_delta")
                frames.append(
                    "data: "
                    + json.dumps(
                        {
                            "type": "content_block_delta",
                            "index": 0,
                            "delta": {"type": "input_json_delta", "partial_json": targs_json},
                        }
                    )
                )
                frames.append("event: content_block_stop")
                frames.append("data: " + json.dumps({"type": "content_block_stop", "index": 0}))
                frames.append("event: message_delta")
                frames.append(
                    "data: "
                    + json.dumps(
                        {
                            "type": "message_delta",
                            "delta": {"stop_reason": "tool_use"},
                            "usage": {"output_tokens": 1},
                        }
                    )
                )
                frames.append("event: message_stop")
                frames.append("data: " + json.dumps({"type": "message_stop"}))
            else:
                frames.append("event: message_start")
                frames.append(
                    "data: "
                    + json.dumps(
                        {
                            "type": "message_start",
                            "message": {
                                "id": msg_id,
                                "type": "message",
                                "role": "assistant",
                                "content": [],
                                "model": model,
                                "usage": {"input_tokens": 1, "output_tokens": 0},
                            },
                        }
                    )
                )
                frames.append("event: content_block_start")
                frames.append(
                    "data: "
                    + json.dumps(
                        {
                            "type": "content_block_start",
                            "index": 0,
                            "content_block": {"type": "text", "text": ""},
                        }
                    )
                )
                frames.append("event: content_block_delta")
                frames.append(
                    "data: "
                    + json.dumps(
                        {
                            "type": "content_block_delta",
                            "index": 0,
                            "delta": {"type": "text_delta", "text": text},
                        }
                    )
                )
                frames.append("event: content_block_stop")
                frames.append("data: " + json.dumps({"type": "content_block_stop", "index": 0}))
                frames.append("event: message_delta")
                frames.append(
                    "data: "
                    + json.dumps(
                        {
                            "type": "message_delta",
                            "delta": {"stop_reason": "end_turn"},
                            "usage": {"output_tokens": 1},
                        }
                    )
                )
                frames.append("event: message_stop")
                frames.append("data: " + json.dumps({"type": "message_stop"}))

        # write frames
        try:
            # Group alternating event/data strings into SSE blocks with a blank
            # line after each data line.
            # Reconstruct: iterate; when we see event line followed by data line, combine.
            i = 0
            # Build list of SSE event blocks
            blocks: list[str] = []
            if dialect in ("openai-responses", "anthropic-messages"):
                i = 0
                while i < len(frames):
                    if frames[i].startswith("event:"):
                        ev = frames[i]
                        data = frames[i + 1] if i + 1 < len(frames) else ""
                        blocks.append(f"{ev}\n{data}\n\n")
                        i += 2
                    else:
                        blocks.append(frames[i] + "\n\n")
                        i += 1
            else:
                for f in frames:
                    blocks.append(f + "\n\n")

            for idx, block in enumerate(blocks):
                if midstream_after and idx >= 1:
                    break
                handler.wfile.write(block.encode())
                handler.wfile.flush()
                if midstream_after:
                    break
        except Exception:
            pass
        # midstream-after: close immediately (handler returns)
        # midstream-before handled earlier

    # ---- lifecycle --------------------------------------------------------
    def close(self) -> None:
        if self._server is not None:
            try:
                self._server.shutdown()
            except Exception:
                pass
            try:
                self._server.server_close()
            except Exception:
                pass
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    def __enter__(self) -> FakeVendors:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # ---- config helpers ---------------------------------------------------
    @staticmethod
    def write_config(home: Any, config: dict[str, Any]) -> str:
        home = Path(home)
        xdg = os.environ.get("XDG_CONFIG_HOME")
        if xdg:
            config_dir = Path(xdg) / "hax"
        else:
            config_dir = home / ".config" / "hax"
        config_dir.mkdir(parents=True, exist_ok=True)
        path = config_dir / "config.json"
        path.write_text(json.dumps(config, indent=2) + "\n")
        return str(path)

    @staticmethod
    def route_config(
        route_id: str,
        base_url: str,
        *,
        api: str | None = None,
        api_key_env: str | None = None,
        api_key_pool_env: str | None = None,
        accounts: Any = None,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        block: dict[str, Any] = {"base_url": base_url}
        if api:
            block["api"] = api
        if api_key_env:
            block["api_key_env"] = api_key_env
        if api_key_pool_env:
            block["api_key_pool_env"] = api_key_pool_env
        if accounts is not None:
            block["accounts"] = accounts
        if extra:
            block.update(extra)
        return {"id": route_id, "base_url": base_url, "_block": block}

    @staticmethod
    def config_for_routes(routes: Any, home: Any = None, *, write: bool = True) -> dict[str, Any]:
        config: dict[str, Any] = {"providers": {}}
        for r in routes:
            if isinstance(r, dict):
                rid = r.get("id") or r.get("route_id") or r.get("name")
                base_url = r.get("base_url")
                api = r.get("api")
                api_key_env = r.get("api_key_env")
                api_key_pool_env = r.get("api_key_pool_env")
                accounts = r.get("accounts")
                extra = r.get("extra")
                block = r.get("_block")
            else:
                rid = getattr(r, "id", None)
                base_url = getattr(r, "base_url", None)
                api = getattr(r, "api", None)
                api_key_env = getattr(r, "api_key_env", None)
                api_key_pool_env = getattr(r, "api_key_pool_env", None)
                accounts = getattr(r, "accounts", None)
                extra = getattr(r, "extra", None)
                block = getattr(r, "_block", None)
            if rid is None:
                raise ValueError("route id missing")
            if block is None:
                block = {"base_url": base_url}
                if api:
                    block["api"] = api
                if api_key_env:
                    block["api_key_env"] = api_key_env
                if api_key_pool_env:
                    block["api_key_pool_env"] = api_key_pool_env
                if accounts is not None:
                    block["accounts"] = accounts
                if extra:
                    block.update(extra)
            # remove helper key
            block = {k: v for k, v in block.items() if k != "_block"}
            config["providers"][rid] = block
        if home is not None and write:
            FakeVendors.write_config(home, config)
        return config
