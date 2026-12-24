import json
import unittest
from hashlib import sha256

from internal.skills.strategy_provider import (
    DEEPSEEK_HOST, DEEPSEEK_MODEL, OPENAI_CONTEXT_WINDOW, OPENAI_HOST,
    RouteConfiguration, RouteRejected, RouteReply, StrategyProvider,
    THINKING_DISABLED, _HOST_ROUTES, _body_upper_bound_tokens,
    check_body_bound, deepseek_configuration,
)

SECRET_REF = "ref-smarton-deepseek-route"
CONFIGURATION_SHA256 = "b" * 64


def configured_route(**changes):
    fields = dict(host=DEEPSEEK_HOST, path="/chat/completions", model=DEEPSEEK_MODEL,
                  thinking=dict(THINKING_DISABLED), secret_ref=SECRET_REF,
                  configuration_sha256=CONFIGURATION_SHA256)
    fields.update(changes)
    return RouteConfiguration(**fields)


def configured_provider(**changes):
    return StrategyProvider(route=configured_route(**changes))


VALID_REPLY = json.dumps({
    "id": "ds-1", "object": "chat.completion", "created": 1,
    "model": DEEPSEEK_MODEL,
    "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"},
                 "finish_reason": "stop"}],
    "usage": {"prompt_tokens": 4, "completion_tokens": 2, "total_tokens": 6},
}).encode("utf-8")


class StrategyProviderTests(unittest.TestCase):

    def test_allowlist_contains_only_deepseek_route_now(self):
        self.assertEqual(set(_HOST_ROUTES), {DEEPSEEK_HOST})
        entry = _HOST_ROUTES[DEEPSEEK_HOST]
        self.assertEqual(entry["path"], "/chat/completions")
        self.assertEqual(entry["models"], frozenset({DEEPSEEK_MODEL}))
        self.assertEqual(entry["thinking"], {"type": "disabled"})

    def test_gpt_host_fails_closed_until_configured(self):
        self.assertNotIn("api.openai.com", _HOST_ROUTES)
        with self.assertRaises(RouteRejected):
            configured_provider(host="api.openai.com", model="gpt-fixture",
                                path="/v1/chat/completions",
                                thinking={"type": "disabled"})

    def test_provider_holds_exactly_one_route(self):
        provider = configured_provider()
        self.assertIs(provider.route.host, DEEPSEEK_HOST)
        self.assertEqual(provider.route.model, DEEPSEEK_MODEL)
        self.assertEqual(provider.route.secret_ref, SECRET_REF)
        self.assertEqual(len(vars(provider)), 1)
        self.assertFalse(hasattr(provider, "retry"))
        self.assertFalse(hasattr(provider, "fallback"))

    def test_unknown_host_fails_closed(self):
        with self.assertRaises(RouteRejected):
            configured_provider(host="example.invalid")

    def test_unknown_model_fails_closed(self):
        with self.assertRaises(RouteRejected):
            configured_provider(model="deepseek-chat")

    def test_wrong_path_fails_closed(self):
        with self.assertRaises(RouteRejected):
            configured_provider(path="/v1/responses")

    def test_wrong_thinking_fails_closed(self):
        with self.assertRaises(RouteRejected):
            configured_provider(thinking={"type": "enabled"})

    def test_bad_secret_ref_fails_closed(self):
        for bad in ("sk-1234567890abcdef", "ref", "ref spaces", ""):
            with self.subTest(secret_ref=bad):
                with self.assertRaises(RouteRejected):
                    configured_provider(secret_ref=bad)

    def test_bad_configuration_digest_fails_closed(self):
        for bad in ("b" * 63, "b" * 65, "g" * 64, ""):
            with self.subTest(digest=bad):
                with self.assertRaises(RouteRejected):
                    configured_provider(configuration_sha256=bad)

    def test_build_request_shape_no_credential(self):
        request = configured_provider().build_request(
            ({"role": "user", "content": "plan the draft"},),
            max_output_tokens=1024)
        self.assertEqual(request["model"], DEEPSEEK_MODEL)
        self.assertEqual(request["thinking"], {"type": "disabled"})
        self.assertEqual(request["stream"], False)
        self.assertEqual(request["max_tokens"], 1024)
        self.assertEqual(request["messages"],
                         [{"role": "user", "content": "plan the draft"}])
        for key in ("api_key", "authorization", "credential", "key", "secret",
                    "password", "token"):
            self.assertNotIn(key, request)

    def test_build_request_rejects_bad_inputs(self):
        provider = configured_provider()
        bad = (({"role": "user", "content": ""},),
               ({"role": "user", "content": "x", "extra": 1},),
               ({"role": "evil", "content": "x"},),
               (),
               "not a tuple")
        for messages in bad:
            with self.subTest(messages=messages):
                with self.assertRaises(RouteRejected):
                    provider.build_request(messages, max_output_tokens=1024)
        for tokens in (0, -1, 32769, 1.5, "1024"):
            with self.subTest(tokens=tokens):
                with self.assertRaises(RouteRejected):
                    provider.build_request(({"role": "user", "content": "x"},),
                                           max_output_tokens=tokens)

    # Defect 1: finish_reason belongs to choices[0], not to the nested message.
    def test_finish_reason_read_from_choice_not_message(self):
        base = json.loads(VALID_REPLY)
        body = json.dumps(base).encode()
        result = configured_provider().check_reply(200, body)
        self.assertEqual(result.finish_reason, "stop")
        # finish_reason only inside message (the old, wrong location) is refused.
        misplaced = {**base, "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": "ok", "finish_reason": "stop"},
        }]}
        with self.assertRaises(RouteRejected):
            configured_provider().check_reply(200, json.dumps(misplaced).encode())

    # Defect 2: RouteReply returns the draft content and its sha256.
    def test_route_reply_returns_content_and_sha256(self):
        content = "draft text for the strategy"
        base = json.loads(VALID_REPLY)
        base["choices"][0]["message"]["content"] = content
        body = json.dumps(base).encode()
        result = configured_provider().check_reply(200, body)
        self.assertEqual(result.content, content)
        self.assertEqual(result.content_sha256,
                         sha256(content.encode("utf-8")).hexdigest())
        self.assertEqual(result.model, DEEPSEEK_MODEL)
        self.assertEqual(result.finish_reason, "stop")

    # Defect 3: only stop is accepted; length, content_filter, tool_calls,
    # function_call are not drafts.
    def test_only_stop_finish_reason_accepted(self):
        base = json.loads(VALID_REPLY)
        for reason in ("length", "content_filter", "tool_calls",
                       "function_call", None, "", "error"):
            body = json.dumps({**base, "choices": [{
                **base["choices"][0], "finish_reason": reason}]}).encode()
            with self.subTest(reason=reason):
                with self.assertRaises(RouteRejected):
                    configured_provider().check_reply(200, body)

    # Defect 4: exactly one choice that is an object, with non-empty text.
    def test_exactly_one_choice_object_with_nonempty_content(self):
        base = json.loads(VALID_REPLY)
        two_choices = {**base, "choices": [base["choices"][0],
                                           dict(base["choices"][0])]}
        with self.assertRaises(RouteRejected):
            configured_provider().check_reply(200,
                                              json.dumps(two_choices).encode())
        choice_not_object = {**base, "choices": ["not an object"]}
        with self.assertRaises(RouteRejected):
            configured_provider().check_reply(200,
                                              json.dumps(choice_not_object).encode())
        empty_content = {**base, "choices": [{
            **base["choices"][0],
            "message": {"role": "assistant", "content": ""},
        }]}
        with self.assertRaises(RouteRejected):
            configured_provider().check_reply(200, json.dumps(empty_content).encode())
        missing_content = {**base, "choices": [{
            **base["choices"][0],
            "message": {"role": "assistant"},
        }]}
        with self.assertRaises(RouteRejected):
            configured_provider().check_reply(200,
                                              json.dumps(missing_content).encode())

    # Defect 5: provider model text never appears in the error message.
    def test_model_mismatch_error_without_model_text(self):
        body = json.dumps({**json.loads(VALID_REPLY),
                           "model": "deepseek-chat"}).encode()
        with self.assertRaises(RouteRejected) as raised:
            configured_provider().check_reply(200, body)
        message = str(raised.exception)
        self.assertNotIn(DEEPSEEK_MODEL, message)
        self.assertNotIn("deepseek-chat", message)

    def test_valid_reply_returns_route_reply(self):
        result = configured_provider().check_reply(200, VALID_REPLY,
                                                   declared_length=len(VALID_REPLY))
        self.assertEqual(result, RouteReply(DEEPSEEK_MODEL, "stop", "ok",
                                            sha256(b"ok").hexdigest(),
                                            4, 2, len(VALID_REPLY)))

    def test_non_200_status_rejected(self):
        for status in (401, 403, 429, 500, 201, None, "200"):
            with self.subTest(status=status):
                with self.assertRaises(RouteRejected):
                    configured_provider().check_reply(status, VALID_REPLY)

    def test_different_model_name_rejected_fail_closed(self):
        body = json.dumps({**json.loads(VALID_REPLY), "model": "deepseek-chat"}).encode()
        with self.assertRaises(RouteRejected):
            configured_provider().check_reply(200, body)

    def test_oversized_body_rejected(self):
        body = b"x" * 262145
        with self.assertRaises(RouteRejected):
            configured_provider().check_reply(200, body)

    def test_declared_length_mismatch_rejected(self):
        with self.assertRaises(RouteRejected):
            configured_provider().check_reply(200, VALID_REPLY,
                                              declared_length=len(VALID_REPLY) + 1)
        with self.assertRaises(RouteRejected):
            configured_provider().check_reply(200, VALID_REPLY,
                                              declared_length=-1)

    def test_missing_or_invalid_usage_tokens_rejected(self):
        base = json.loads(VALID_REPLY)
        bodies = (json.dumps({k: v for k, v in base.items() if k != "usage"}).encode(),
                  json.dumps({**base, "usage": None}).encode(),
                  json.dumps({**base, "usage": {}}).encode(),
                  json.dumps({**base, "usage": {"prompt_tokens": 0,
                                                  "completion_tokens": 2}}).encode(),
                  json.dumps({**base, "usage": {"prompt_tokens": 4,
                                                  "completion_tokens": "2"}}).encode(),
                  json.dumps({**base, "usage": {"prompt_tokens": -1,
                                                  "completion_tokens": 2}}).encode())
        for body in bodies:
            with self.assertRaises(RouteRejected):
                configured_provider().check_reply(200, body)

    def test_no_network_imports_in_module_ast(self):
        import ast
        import internal.skills.strategy_provider as module
        tree = ast.parse(open(module.__file__, encoding="utf-8").read())
        banned = {"socket", "ssl", "urllib", "requests", "httpx", "http"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], banned)
            elif isinstance(node, ast.ImportFrom):
                self.assertNotIn((node.module or "").split(".")[0], banned)

    def test_duplicate_json_keys_in_reply_refused(self):
        body = ('{"id": "ds-1", "object": "chat.completion", "created": 1, '
                '"model": "%s", "model": "deepseek-chat", '
                '"choices": [{"index": 0, "message": {"role": "assistant", '
                '"content": "ok"}, "finish_reason": "stop"}], '
                '"usage": {"prompt_tokens": 4, "completion_tokens": 2}}'
                % DEEPSEEK_MODEL).encode()
        with self.assertRaises(RouteRejected):
            configured_provider().check_reply(200, body)

    def test_secret_reference_only_no_credential_value(self):
        provider = configured_provider()
        self.assertTrue(SECRET_REF.startswith("ref-"))
        self.assertEqual(provider.route.secret_ref, SECRET_REF)
        self.assertNotIn("sk-", provider.route.secret_ref)
        self.assertNotIn("sk-", deepseek_configuration(secret_ref=SECRET_REF,
                                                       configuration_sha256=CONFIGURATION_SHA256).secret_ref)

    def test_openai_host_not_configured_fails_closed(self):
        self.assertIn(OPENAI_HOST, ("api.openai.com",))
        self.assertNotIn(OPENAI_HOST, _HOST_ROUTES)

    def test_body_upper_bound_is_byte_count(self):
        body = b'{"model": "gpt-primary", "messages": [{"role": "user", "content": "hello"}]}'
        self.assertEqual(_body_upper_bound_tokens(body), len(body))
        for bad in ("not bytes", None, 123, [1, 2]):
            with self.subTest(body=bad):
                with self.assertRaises(RouteRejected):
                    _body_upper_bound_tokens(bad)

    def test_check_body_bound_accepts_under_context_window(self):
        body = b'{"model": "gpt-primary", "messages": [{"role": "user", "content": "short"}]}'
        binding = check_body_bound(body, "gpt-primary", secret_ref=SECRET_REF,
                                   configuration_sha256=CONFIGURATION_SHA256)
        self.assertEqual(binding["model"], "gpt-primary")
        self.assertEqual(binding["body_digest"],
                         sha256(body).hexdigest())
        self.assertEqual(binding["upper_bound_tokens"], len(body))
        self.assertEqual(binding["context_window"], OPENAI_CONTEXT_WINDOW["gpt-primary"])
        self.assertEqual(binding["secret_ref"], SECRET_REF)
        self.assertEqual(binding["configuration_sha256"], CONFIGURATION_SHA256)
        self.assertLessEqual(binding["upper_bound_tokens"], binding["context_window"])

    def test_check_body_bound_refuses_over_context_window(self):
        # A body whose byte count exceeds the model's context window is refused.
        body = b"x" * (OPENAI_CONTEXT_WINDOW["gpt-primary"] + 1)
        with self.assertRaises(RouteRejected):
            check_body_bound(body, "gpt-primary", secret_ref=SECRET_REF,
                             configuration_sha256=CONFIGURATION_SHA256)

    def test_check_body_bound_unknown_model_refused(self):
        body = b'{"model": "unknown", "messages": [{"role": "user", "content": "x"}]}'
        with self.assertRaises(RouteRejected):
            check_body_bound(body, "unknown-model", secret_ref=SECRET_REF,
                             configuration_sha256=CONFIGURATION_SHA256)

    def test_check_body_bound_digest_matches_exact_body(self):
        body_a = b'{"model": "gpt-primary"}'
        body_b = b'{"model": "gpt-primary"} '
        bind_a = check_body_bound(body_a, "gpt-primary", secret_ref=SECRET_REF,
                                  configuration_sha256=CONFIGURATION_SHA256)
        bind_b = check_body_bound(body_b, "gpt-primary", secret_ref=SECRET_REF,
                                  configuration_sha256=CONFIGURATION_SHA256)
        self.assertNotEqual(bind_a["body_digest"], bind_b["body_digest"])
        self.assertEqual(bind_a["body_digest"], sha256(body_a).hexdigest())
        self.assertEqual(bind_b["body_digest"], sha256(body_b).hexdigest())

    def test_check_body_bound_runs_before_any_key_read(self):
        # This module holds only a secret reference name, never a key value,
        # so the bound check necessarily precedes any key read.
        import internal.skills.strategy_provider as module
        source = open(module.__file__, encoding="utf-8").read()
        self.assertNotIn("api_key", source)
        self.assertNotIn("authorization", source.lower().replace("_", ""))
        for key_word in ("sk-", "secret_key", "private_key", "credential", "password"):
            self.assertNotIn(key_word, source)
