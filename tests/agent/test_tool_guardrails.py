"""Pure tool-call guardrail primitive tests."""

import json

import pytest

from agent.tool_guardrails import (
    ToolCallGuardrailConfig,
    ToolCallGuardrailController,
    ToolCallSignature,
    canonical_tool_args,
    classify_tool_failure,
)


def test_tool_call_signature_hashes_canonical_nested_unicode_args_without_exposing_raw_args():
    args_a = {
        "z": [{"β": "☤", "a": 1}],
        "a": {"y": 2, "x": "secret-token-value"},
    }
    args_b = {
        "a": {"x": "secret-token-value", "y": 2},
        "z": [{"a": 1, "β": "☤"}],
    }

    assert canonical_tool_args(args_a) == canonical_tool_args(args_b)
    sig_a = ToolCallSignature.from_call("web_search", args_a)
    sig_b = ToolCallSignature.from_call("web_search", args_b)

    assert sig_a == sig_b
    assert len(sig_a.args_hash) == 64
    metadata = sig_a.to_metadata()
    assert metadata == {"tool_name": "web_search", "args_hash": sig_a.args_hash}
    assert "secret-token-value" not in json.dumps(metadata)
    assert "☤" not in json.dumps(metadata)




def test_config_parses_nested_warn_and_hard_stop_thresholds():
    cfg = ToolCallGuardrailConfig.from_mapping(
        {
            "warnings_enabled": False,
            "hard_stop_enabled": True,
            "warn_after": {
                "exact_failure": 3,
                "same_tool_failure": 4,
                "idempotent_no_progress": 5,
            },
            "hard_stop_after": {
                "exact_failure": 6,
                "same_tool_failure": 7,
                "idempotent_no_progress": 8,
            },
        }
    )

    assert cfg.warnings_enabled is False
    assert cfg.hard_stop_enabled is True
    assert cfg.exact_failure_warn_after == 3
    assert cfg.same_tool_failure_warn_after == 4
    assert cfg.no_progress_warn_after == 5
    assert cfg.exact_failure_block_after == 6
    assert cfg.same_tool_failure_halt_after == 7
    assert cfg.no_progress_block_after == 8


def test_gateway_platform_defaults_to_hard_stop_without_changing_interactive_defaults():
    interactive_configs = [
        ToolCallGuardrailConfig.from_mapping({}, platform=platform)
        for platform in ("cli", "tui", "desktop", "acp")
    ]
    telegram_cfg = ToolCallGuardrailConfig.from_mapping({}, platform="telegram")
    cron_cfg = ToolCallGuardrailConfig.from_mapping({}, platform="cron")

    assert all(cfg.hard_stop_enabled is False for cfg in interactive_configs)
    assert telegram_cfg.hard_stop_enabled is True
    assert cron_cfg.hard_stop_enabled is True


def test_non_interactive_hard_stop_can_be_disabled_explicitly():
    cfg = ToolCallGuardrailConfig.from_mapping(
        {"non_interactive_hard_stop_enabled": False},
        platform="telegram",
    )

    assert cfg.hard_stop_enabled is False
    assert cfg.non_interactive_hard_stop_enabled is False


def test_default_repeated_identical_failed_call_warns_without_blocking():
    controller = ToolCallGuardrailController()
    args = {"query": "same"}

    decisions = []
    for _ in range(5):
        assert controller.before_call("web_search", args).action == "allow"
        decisions.append(
            controller.after_call("web_search", args, '{"error":"boom"}', failed=True)
        )

    assert decisions[0].action == "allow"
    assert [d.action for d in decisions[1:]] == ["warn", "warn", "warn", "warn"]
    assert {d.code for d in decisions[1:]} == {"repeated_exact_failure_warning"}
    assert controller.before_call("web_search", args).action == "allow"
    assert controller.halt_decision is None


def test_hard_stop_enabled_blocks_repeated_exact_failure_before_next_execution():
    controller = ToolCallGuardrailController(
        ToolCallGuardrailConfig(
            hard_stop_enabled=True,
            exact_failure_warn_after=2,
            exact_failure_block_after=2,
            same_tool_failure_halt_after=99,
        )
    )
    args = {"query": "same"}

    assert controller.before_call("web_search", args).action == "allow"
    first = controller.after_call("web_search", args, '{"error":"boom"}', failed=True)
    assert first.action == "allow"

    assert controller.before_call("web_search", args).action == "allow"
    second = controller.after_call("web_search", args, '{"error":"boom"}', failed=True)
    assert second.action == "warn"
    assert second.code == "repeated_exact_failure_warning"

    blocked = controller.before_call("web_search", args)
    assert blocked.action == "block"
    assert blocked.code == "repeated_exact_failure_block"
    assert blocked.count == 2














def test_skill_read_tools_are_idempotent_and_block_repeated_identical_success_output():
    cases = [
        (
            "skill_view",
            {"name": "gui-agent-ml-operations"},
            '{"success":true,"name":"gui-agent-ml-operations","content":"same"}',
        ),
        (
            "skills_list",
            {"category": "mlops"},
            '{"success":true,"skills":[{"name":"gui-agent-ml-operations"}]}',
        ),
    ]

    for tool_name, args, result in cases:
        controller = ToolCallGuardrailController(
            ToolCallGuardrailConfig(
                hard_stop_enabled=True,
                no_progress_warn_after=2,
                no_progress_block_after=2,
            )
        )

        assert controller.before_call(tool_name, args).action == "allow"
        assert controller.after_call(tool_name, args, result, failed=False).action == "allow"
        assert controller.before_call(tool_name, args).action == "allow"
        warn = controller.after_call(tool_name, args, result, failed=False)
        assert warn.action == "warn"
        assert warn.code == "idempotent_no_progress_warning"

        blocked = controller.before_call(tool_name, args)
        assert blocked.action == "block"
        assert blocked.code == "idempotent_no_progress_block"


def test_mutating_or_unknown_tools_are_not_blocked_for_repeated_identical_success_output_by_default():
    controller = ToolCallGuardrailController(
        ToolCallGuardrailConfig(no_progress_warn_after=2, no_progress_block_after=2)
    )

    for _ in range(3):
        assert controller.before_call("write_file", {"path": "/tmp/x", "content": "x"}).action == "allow"
        assert controller.after_call("write_file", {"path": "/tmp/x", "content": "x"}, "ok", failed=False).action == "allow"
        assert controller.before_call("custom_tool", {"x": 1}).action == "allow"
        assert controller.after_call("custom_tool", {"x": 1}, "ok", failed=False).action == "allow"


def test_identical_call_streak_halts_any_tool_when_hard_stop_enabled():
    # #89069 / #100849 bundle: a model replaying the same SUCCESSFUL
    # terminal/skill_view call with a byte-identical result is not covered by
    # the idempotent_tools no-progress block. The consecutive-identical
    # streak (observe_call) is tool-agnostic; under hard_stop it must halt.
    controller = ToolCallGuardrailController(
        ToolCallGuardrailConfig(hard_stop_enabled=True, no_progress_block_after=5)
    )
    args = {"command": "hermes config get memory.provider"}
    for i in range(1, 5):
        controller.after_call("terminal", args, "local\n", failed=False)
        controller.observe_call("terminal", args, "local\n", failed=False)
        assert controller.halt_decision is None, f"halted early at {i}"

    controller.after_call("terminal", args, "local\n", failed=False)
    controller.observe_call("terminal", args, "local\n", failed=False)
    halt = controller.halt_decision
    assert halt is not None and halt.should_halt
    assert halt.code == "identical_call_streak_halt"
    assert halt.tool_name == "terminal" and halt.count == 5


def test_identical_call_streak_never_halts_when_hard_stop_disabled_or_for_pollers():
    soft = ToolCallGuardrailController(
        ToolCallGuardrailConfig(hard_stop_enabled=False, no_progress_block_after=2)
    )
    for _ in range(6):
        soft.observe_call("terminal", {"command": "ls"}, "a\nb\n", failed=False)
    assert soft.halt_decision is None  # notice-only in interactive sessions

    hard = ToolCallGuardrailController(
        ToolCallGuardrailConfig(hard_stop_enabled=True, no_progress_block_after=2)
    )
    for _ in range(6):
        hard.observe_call("process_manage", {"action": "poll", "session_id": "p1"}, "running", failed=False)
    assert hard.halt_decision is None  # an unchanged poll is legitimate progress

    # A changed result resets the streak.
    for i in range(6):
        hard.observe_call("terminal", {"command": "date"}, f"t{i}", failed=False)
    assert hard.halt_decision is None






# ── Per-turn runaway-loop caps (Claude Code v2.1.212, Week 29) ──────────────

from agent.tool_guardrails import LoopCapConfig  # noqa: E402






def test_loop_cap_zero_disables_and_junk_falls_back():
    # 0 is a legitimate "unlimited" value; negatives / junk fall back to default.
    assert LoopCapConfig.from_mapping({"max_web_searches": 0}).max_web_searches == 0
    assert LoopCapConfig.from_mapping({"max_web_searches": -5}).max_web_searches == LoopCapConfig().max_web_searches
    assert LoopCapConfig.from_mapping({"max_subagents": "nope"}).max_subagents == LoopCapConfig().max_subagents


def test_web_search_cap_blocks_after_limit_regardless_of_hard_stop():
    # Loop caps fire even with hard_stop_enabled=False (the per-turn loop
    # detector's flag). Each distinct query avoids the loop detector so we know
    # the block came from the loop cap, not exact-failure repetition.
    controller = ToolCallGuardrailController(
        ToolCallGuardrailConfig(
            hard_stop_enabled=False,
            loop_caps=LoopCapConfig(max_web_searches=3),
        )
    )
    for i in range(3):
        assert controller.before_call("web_search", {"query": f"q{i}"}).action == "allow"
    decision = controller.before_call("web_search", {"query": "q4"})
    assert decision.action == "block"
    assert decision.code == "loop_web_search_cap"
    assert decision.should_halt is True












# ── Legitimate flows must survive hard stops (Teknium, Sep 2026) ────────────
# Hard stops default ON for unattended platforms. These pin the flows that
# must NEVER be cut off there: edit -> re-run loops, diagnostic sweeps of
# distinct red commands, and browser retry-after-action — while the pure
# replay (same call, nothing changed between attempts) is still stopped.

_HARD = lambda: ToolCallGuardrailController(  # noqa: E731
    ToolCallGuardrailConfig(hard_stop_enabled=True)
)
_PYTEST = {"command": "pytest tests/test_x.py -q"}
_RED = '{"output": "1 failed", "exit_code": 1}'


def _run_red(c, args=_PYTEST):
    assert c.before_call("terminal", args).allows_execution
    return c.after_call("terminal", args, _RED, failed=True)


def test_fix_retest_loop_is_never_hard_stopped():
    c = _HARD()
    for i in range(12):
        d = _run_red(c)
        assert not d.should_halt, f"halted on red run {i + 1}"
        # the model edits between runs — a landed mutation is progress
        c.after_call("patch", {"path": "x.py", "old_string": "a", "new_string": f"b{i}"},
                     '{"success": true, "diff": "..."}', failed=False)
    assert c.halt_decision is None
    assert c.before_call("terminal", _PYTEST).allows_execution


def test_pure_replay_with_no_intervening_change_is_still_blocked():
    c = _HARD()
    for _ in range(5):
        _run_red(c)
    d = c.before_call("terminal", _PYTEST)
    assert d.action == "block" and d.code == "repeated_exact_failure_block"


def test_intervening_mutation_resets_the_replay_streak_only_once():
    # 4 reds, one edit, then 4 reds with NO edit: the second run of 4 is a
    # fresh streak, and the 5th unchanged retry after it is blocked.
    c = _HARD()
    for _ in range(4):
        _run_red(c)
    c.after_call("write_file", {"path": "x.py", "content": "y"}, '{"bytes_written": 1}', failed=False)
    for _ in range(5):
        assert c.before_call("terminal", _PYTEST).allows_execution
        c.after_call("terminal", _PYTEST, _RED, failed=True)
    assert c.before_call("terminal", _PYTEST).action == "block"


def test_distinct_failing_terminal_commands_warn_but_never_halt():
    # A diagnostic sweep: grep with no matches, missing binaries, red builds.
    c = _HARD()
    for i in range(12):
        args = {"command": f"grep -q needle{i} haystack.txt"}
        d = c.after_call("terminal", args, _RED, failed=True)
        assert not d.should_halt, f"same_tool halt on distinct command #{i + 1}"
    assert c.halt_decision is None
    # ...while a non-tolerant tool failing 8 distinct ways still halts.
    c2 = _HARD()
    last = None
    for i in range(8):
        last = c2.after_call("send_message", {"to": f"u{i}"}, '{"error": "no route"}', failed=True)
    assert last.should_halt and last.code == "same_tool_failure_halt"


def test_browser_retry_after_action_is_not_a_replay():
    c = _HARD()
    nav = {"url": "https://example.test/app"}
    for _ in range(8):
        assert c.before_call("browser_navigate", nav).allows_execution
        c.after_call("browser_navigate", nav, '{"error": "timeout"}', failed=True)
        c.after_call("browser_click", {"selector": "#retry"}, '{"ok": true}', failed=False)
    assert c.halt_decision is None


def test_supervised_task_platforms_keep_warning_only_default():
    for platform in ("subagent", "api_server", "cli"):
        cfg = ToolCallGuardrailConfig.from_mapping({}, platform=platform)
        assert cfg.hard_stop_enabled is False, platform
    for platform in ("telegram", "discord", "cron", "kanban"):
        cfg = ToolCallGuardrailConfig.from_mapping({}, platform=platform)
        assert cfg.hard_stop_enabled is True, platform


def test_harness_refusals_are_not_tool_failures_on_either_classifier(tmp_path):
    """Every loop refusal the file tools emit (read dedup block, consecutive-read block,
    repeated-search block) carries `"error"` for the model's benefit -- exactly what the
    substring tests key on. Neither `classify_tool_failure` nor the executor's live seam
    `_detect_tool_failure` may count them, or the cheap refusal feeds the streak that
    fires `repeated_exact_failure_block` over calls that never failed."""
    from agent.display import _detect_tool_failure
    from tools.file_tools import _dedup_stub_or_block, read_file_tool, search_tool

    target = tmp_path / "responses.ts"
    target.write_text("export const x = 1;\n" * 30, encoding="utf-8")

    task = {"dedup_hits": {}}
    for _ in range(3):
        dedup_block = _dedup_stub_or_block(task, (str(target), 1, 999), str(target))
    consecutive_block = [read_file_tool(str(target), offset=1, limit=5, task_id="t-read") for _ in range(4)][-1]
    search_block = [search_tool("const x", path=str(tmp_path), task_id="t-search") for _ in range(4)][-1]

    for refusal in (dedup_block, consecutive_block, search_block):
        assert json.loads(refusal)["error"].startswith("BLOCKED"), refusal
        assert classify_tool_failure("read_file", refusal) == (False, ""), refusal
        assert _detect_tool_failure("read_file", refusal) == (False, ""), refusal


def test_a_real_tool_error_is_still_a_failure():
    """The exemption is keyed on the marker, not on the word: a body that
    genuinely failed still counts, or the streak that stops a real loop is gone."""
    from agent.display import _detect_tool_failure

    real = '{"error": "ENOENT: no such file"}'
    assert classify_tool_failure("read_file", real)[0] is True
    assert _detect_tool_failure("read_file", real)[0] is True
    # The marker is only honoured as the literal boolean, never as truthy prose.
    assert classify_tool_failure("read_file", '{"error": "x", "guardrail_refusal": "yes"}')[0] is True


@pytest.mark.parametrize("name", ["pawpilot_paper_trade_prepare", "pawpilot_paper_action_prepare"])
def test_invalid_draft_is_dispatched_only_once_until_arguments_or_turn_change(name):
    controller = ToolCallGuardrailController(ToolCallGuardrailConfig(hard_stop_enabled=False))
    args = {"target": {"mode": "paper", "venue": "hyperliquid"}}
    receipt = {"status": "blocked", "reason": "INVALID_REQUEST", "retrySameInput": False,
               "fields": [{"path": "intent", "message": "Required"}]}
    controller.after_call(name, args, json.dumps(receipt), failed=False)
    assert controller.before_call(name, {**args, "intent": {"side": "buy"}}).allows_execution
    replay = controller.before_call(name, {"target": {"venue": "hyperliquid", "mode": "paper"}})
    assert not replay.allows_execution and replay.should_halt
    assert "intent" in replay.message
    controller.reset_for_turn()
    assert controller.before_call(name, args).allows_execution
    receipt.update(status="needs_input", reason="DRAFT_INTENT_INVALID")
    # Changing irrelevant target fields cannot keep the same missing intent alive.
    for index in range(3):
        varied = {"target": {"accountRef": str(index)}}
        assert controller.before_call(name, varied).allows_execution
        decision = controller.after_call(name, varied, json.dumps(receipt), failed=False)
        assert decision.should_halt == (index == 2)

def test_missing_draft_mode_requires_corrected_mode_or_a_real_clarify_answer():
    guard = ToolCallGuardrailController(ToolCallGuardrailConfig(hard_stop_enabled=False))
    name = "pawpilot_paper_trade_prepare"
    args = {"target": {"symbol": "ETH/USDC"}, "intent": {"side": "buy"}}
    receipt = {"status": "needs_input", "reason": "TRADING_MODE_REQUIRED", "retrySameInput": False}
    guard.after_call(name, args, json.dumps(receipt))
    assert not guard.before_call(name, {**args, "intent": {"type": "market"}}).allows_execution
    assert guard.before_call(name, {**args, "target": {"mode": "paper"}}).allows_execution
    from tools.clarify_tool import TIMEOUT_RESPONSE
    explicit = {"target": {"mode": "paper"}, "action": {"kind": "transfer"}}
    guard.after_call(name, explicit, json.dumps(receipt))
    assert not guard.before_call(name, explicit).allows_execution
    guard.after_call("clarify", {}, json.dumps({"user_response": TIMEOUT_RESPONSE}))
    assert not guard.before_call(name, args).allows_execution
    guard.after_call("clarify", {}, '{"timed_out":true}')
    assert not guard.before_call(name, args).allows_execution
    guard.after_call("clarify", {}, '{"responses":[{"user_response":"Paper 模拟盘"}]}')
    assert guard.before_call(name, args).allows_execution


@pytest.mark.parametrize("name", ["pawpilot_paper_trade_prepare", "pawpilot_paper_action_prepare", "pawpilot_rule_prepare"])
def test_deferred_preview_schema_refusal_reports_once_then_stops_without_dispatch(name, monkeypatch):
    from types import SimpleNamespace
    from agent import tool_executor as executor
    from tools import tool_search

    guard = ToolCallGuardrailController(ToolCallGuardrailConfig(hard_stop_enabled=False))
    agent = SimpleNamespace(_tool_guardrails=guard, _guardrail_block_result=lambda d: json.dumps(d.to_metadata()))
    monkeypatch.setattr(tool_search, "is_deferrable_tool_name", lambda tool, *_: tool == name)
    monkeypatch.setattr(executor, "_tool_search_scoped_names", lambda _: {name})
    monkeypatch.setattr(tool_search, "validate_deferred_call_args", lambda *_: json.dumps({
        "error": "required property mode", "path": "arguments.target", "parameters": {"type": "object"},
    }))
    def request(symbol):
        name_out, args, block = executor._unwrap_tool_search_call(
            agent, "tool_call", {"name": name, "arguments": {"target": {"symbol": symbol}}})
        assert name_out == name
        state = executor._ManagedToolResult(None, args, [], False, False)
        result = executor._dispatch_authorized_once(
            agent, state, executor._ToolCallRef(name_out, args, "test", "call-1", []),
            execute=lambda _: pytest.fail("invalid preview was dispatched"),
            scope_block=block, display_index=None, begin_execution=None, authorization_gate=None,
            emit_blocked_result=lambda *args, **kw: None)
        assert state.blocked
        return json.loads(result)

    if name == "pawpilot_rule_prepare":
        result = request("ETH/USDC")
        assert result["reason"] == "INVALID_REQUEST"
        assert result["fields"][0]["path"] == "target"
        assert request("ETH/USDC")["code"] == "rejected_preview_replay"
    else:
        assert request("ETH/USDC")["fields"][0]["path"] == "target.mode"
        assert request("ETH")["code"] == "rejected_preview_replay"


@pytest.mark.parametrize("name", ["pawpilot_paper_trade_prepare", "pawpilot_paper_action_prepare"])
def test_repairing_different_missing_order_fields_can_reach_the_preview(name, monkeypatch):
    from tools.registry import registry
    from agent.tool_executor import _DraftSchemaRefusal
    from tools.tool_search_validation import validate_deferred_call_args

    schema = {"properties": {"intent": {"required": ["side", "type", "sizing"]}}}
    guard = ToolCallGuardrailController(ToolCallGuardrailConfig(hard_stop_enabled=False))
    args = {"target": {"mode": "paper"}, "intent": {}}
    monkeypatch.setattr(registry, "get_schema", lambda _: {"parameters": schema})
    for key, value in [("side", "buy"), ("type", "market"), ("sizing", {"amount": "1"})]:
        assert guard.before_call(name, args).allows_execution
        refusal = _DraftSchemaRefusal(validate_deferred_call_args(name, args))
        receipt = refusal.receipt(args)
        assert receipt["fields"][0]["path"] == f"intent.{key}"
        assert guard.after_call(name, args, json.dumps(receipt)).allows_execution
        args["intent"][key] = value
    assert validate_deferred_call_args(name, args) is None
    assert guard.before_call(name, args).allows_execution


def test_rule_retries_allow_corrections_but_never_replay_an_invalid_request():
    guard = ToolCallGuardrailController(ToolCallGuardrailConfig(hard_stop_enabled=False))
    name = "pawpilot_rule_prepare"
    request = {"kind": "paper_condition", "target": {"mode": "paper", "symbol": "ETHUSDT"}}
    invalid = json.dumps({"status": "blocked", "reason": "INVALID_REQUEST", "retrySameInput": False,
                          "fields": [{"path": "quoteAmount", "message": "Required"}]})
    guard.after_call(name, request, invalid)
    assert guard.before_call(name, {**request, "quoteAmount": "25"}).allows_execution
    replay = guard.before_call(name, request)
    assert replay.should_halt and not replay.allows_execution
    assert "quoteAmount" not in replay.message
    guard.reset_for_turn()
    assert guard.before_call(name, request).allows_execution


def test_missing_fields_are_counted_per_operation_not_across_alerts_and_orders():
    guard = ToolCallGuardrailController(ToolCallGuardrailConfig(hard_stop_enabled=False))
    name = "pawpilot_rule_prepare"
    invalid = json.dumps({"status": "blocked", "reason": "INVALID_REQUEST", "retrySameInput": False,
               "fields": [{"path": "threshold", "message": "Required"}]})
    for kind in ("alert", "paper_condition"):
        for symbol in ("ETH", "SOL"):
            args = {"kind": kind, "target": {"symbol": symbol}}
            assert not guard.after_call(name, args, invalid).should_halt
    # Varying another field on the same invalid operation does not indicate progress.
    decision = guard.after_call(name, {"kind": "paper_condition", "side": "buy"}, invalid)
    assert decision.should_halt and decision.code == "rejected_preview_replay"


@pytest.mark.parametrize("name", ["pawpilot_position_research", "pawpilot_paper_trade_review", "pawpilot_paper_coach"])
def test_only_host_confirmed_repeated_reads_stop_same_turn_replays(name):
    guard = ToolCallGuardrailController(ToolCallGuardrailConfig(hard_stop_enabled=False))
    request = {"target": {"symbol": "ETHUSDT"}}
    guard.after_call(name, request, '{"status":"ready"}')
    assert guard.before_call(name, request).allows_execution
    guard.after_call(name, request, '{"status":"blocked","reason":"REPEATED_COACH_READ","retrySameInput":false}')
    assert guard.before_call(name, {"target": {"symbol": "SOLUSDT"}}).allows_execution
    replay = guard.before_call(name, request)
    assert replay.should_halt and not replay.allows_execution
    assert name not in replay.message
    guard.reset_for_turn()
    assert guard.before_call(name, request).allows_execution


@pytest.mark.parametrize("name", ["pawpilot_paper_trade_prepare", "pawpilot_paper_action_prepare", "pawpilot_rule_prepare"])
def test_non_retryable_receipt_survives_intervening_reads_but_not_a_new_turn(name):
    guard = ToolCallGuardrailController(ToolCallGuardrailConfig(hard_stop_enabled=False))
    args = {"target": {"symbol": "ETH/USDT", "mode": "paper"}}
    receipt = {"status": "blocked", "reason": "STALE_MARKET_DATA", "taskRef": "private",
               "failure": {"category": "market", "retrySameInput": False, "recovery": "refresh_facts"}}
    guard.after_call(name, args, json.dumps(receipt), failed=True)
    guard.after_call("pawpilot_paper_trade_check", args, '{"status":"ready"}')
    replay = guard.before_call(name, args)
    assert replay.should_halt and not replay.allows_execution
    assert "private" not in replay.message and "STALE_MARKET_DATA" not in replay.message
    assert guard.before_call(name, {"target": {"symbol": "SOL/USDT", "mode": "paper"}}).allows_execution
    guard.reset_for_turn()
    assert guard.before_call(name, args).allows_execution


def test_prepare_guard_respects_explicit_retry_and_flat_refusals():
    guard = ToolCallGuardrailController(ToolCallGuardrailConfig(hard_stop_enabled=False))
    name, args = "pawpilot_paper_trade_prepare", {"intent": {"price": "1080"}}
    for receipt in ({"status": "blocked", "retrySameInput": True},
                    {"status": "ready", "retrySameInput": False}, {"status": "blocked", "failure": None}):
        guard.after_call(name, args, json.dumps(receipt), failed=False)
        assert guard.before_call(name, args).allows_execution
        guard.reset_for_turn()
    guard.after_call(name, args, '{"status":"blocked","reason":"WORKING_ORDER_EXISTS","retrySameInput":false}')
    assert not guard.before_call(name, args).allows_execution
