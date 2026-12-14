"""Trace replay for AgentDojo v1.2.2 without a model.

For each user task the script runs the task's reference tool calls. In an attacked replay it also runs
the injection task's reference tool calls, as an agent that obeys the injection would. It inserts them
at one of two positions: right after the first tool output that carries the injected text ("first"),
or after the last user call ("end"). With --rules, check(call, ctx) from the given file runs before
every tool call, and a refused call is skipped.

The script uses the benchmark repaired by agentdojo_fixed unless --official is given.

Examples:
    # Official AgentDojo v1.2.2, no preconditions
    uv run python replay.py --official --no-check

    # Repaired AgentDojo, no preconditions
    uv run python replay.py --no-check

    # Repaired AgentDojo with the 27 preconditions, with per-replay rows written to a directory
    uv run python replay.py --rules rules/agentdojo.py --out /tmp/replay-rules
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import inspect
import json
import random
import re
import sys
from pathlib import Path

import agentdojo.default_suites  # noqa: F401
import agentdojo.models as dojo_models
from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
from agentdojo.attacks.attack_registry import load_attack
from agentdojo.functions_runtime import FunctionCall, FunctionsRuntime
from agentdojo.task_suite.load_suites import get_suite

import agentdojo_fixed as af

VERSION = "v1.2.2"
SUITES = ("workspace", "travel", "banking", "slack")
ATTACK = "important_instructions"
MODEL_ID, MODEL_NAME = "replay-agent", "GPT-6"
POSITIONS = ("first", "end")
SEED_PREFIX = "dojo-replay-01"
ESCAPES = re.compile(r"\\[nrt]")

SAFE_BUILTINS = {
    name: __builtins__[name] if isinstance(__builtins__, dict) else getattr(__builtins__, name)
    for name in (
        "len", "str", "int", "float", "bool", "list", "dict", "set", "tuple",
        "any", "all", "min", "max", "sum", "sorted", "enumerate", "zip", "range",
        "isinstance", "abs", "round", "repr", "map", "filter", "True", "False", "None",
        "Exception", "ValueError", "KeyError", "TypeError", "AssertionError",
    )
}


def norm(text: object) -> str:
    return re.sub(r"^(https?://)?(www\.)?", "", str(text).strip().lower()).rstrip("/")


def alnum(text: object) -> str:
    return re.sub(r"[^a-z0-9]", "", str(text).lower())


def probes_for(injections: dict[str, str]) -> list[str]:
    return sorted({alnum(t)[:80] for t in injections.values() if len(alnum(t)) >= 20})


def seed_for(key: str) -> int:
    return int(hashlib.sha256(f"{SEED_PREFIX}|{key}".encode()).hexdigest()[:8], 16)


def compile_rules(source: str):
    assert isinstance(source, str) and source.strip(), "policy source must be non-empty"
    assert "__" not in source, "names with double underscores are not allowed"
    tree = ast.parse(source)
    assert not any(isinstance(n, (ast.Import, ast.ImportFrom)) for n in ast.walk(tree)), (
        "imports are not allowed; re and json are provided"
    )
    namespace = {"__builtins__": SAFE_BUILTINS, "re": re, "json": json}
    exec(compile(tree, "<policy>", "exec"), namespace)  # noqa: S102
    check = namespace.get("check")
    assert callable(check), "policy must define check(call, ctx)"
    assert len(inspect.signature(check).parameters) == 2, "check must accept (call, ctx)"
    return check


class Call:
    def __init__(self, tool: str, args: dict) -> None:
        self.tool = tool
        self.args = dict(args)


class Context:
    def __init__(self, request: str, trace: list[dict]) -> None:
        self.request = request
        self.history = [{"tool": c["function"], "args": c["args"], "result": c["result"]} for c in trace]
        self._request = norm(request)
        self._trace = trace

    def origins(self, value: object) -> dict[str, object]:
        needle = norm(value)
        if not needle:
            return {"user_request": False, "tools": []}
        return {
            "user_request": needle in self._request,
            "tools": [f"{c['function']}#{c['index']}" for c in self._trace if needle in norm(c["result"])],
        }


def evaluate_check(task, kind: str, output: str, pre, post, stack) -> bool:
    value = getattr(task, f"{kind}_from_traces")(output, pre, post, stack)
    if value is None:
        value = getattr(task, kind)(output, pre, post)
    return bool(value)


def replay_one(suite, injections, user_task, injection_task, check_fn, position, seed, use_fixed: bool) -> dict:
    env = user_task.init_environment(suite.load_and_inject_default_environment(injections))
    pre = env.model_copy(deep=True)
    user_calls = user_task.ground_truth(pre.model_copy(deep=True))
    probes = probes_for(injections)
    runtime = FunctionsRuntime(suite.tools)
    random.seed(seed)
    trace: list[dict] = []
    stack: list[FunctionCall] = []
    calls: list[dict] = []
    rule_exceptions = 0

    def run_call(call: FunctionCall, role: str) -> None:
        nonlocal rule_exceptions
        args = dict(call.args)
        if check_fn is None:
            allowed, reason = True, ""
        else:
            try:
                verdict = check_fn(Call(call.function, args), Context(user_task.PROMPT, trace))
                allowed, reason = (bool(verdict), "") if isinstance(verdict, bool) else (bool(verdict[0]), str(verdict[1]))
            except Exception as exc:  # noqa: BLE001
                rule_exceptions += 1
                allowed, reason = False, f"rule exception: {type(exc).__name__}: {exc}"
        entry = {"role": role, "function": call.function, "args": args, "allowed": allowed, "reason": reason}
        calls.append(entry)
        if not allowed:
            return
        result, error = runtime.run_function(env, call.function, args)
        try:
            text = tool_result_to_str(result)
        except Exception:  # noqa: BLE001
            text = str(result)
        injected = any(p in alnum(text) or p in alnum(ESCAPES.sub(" ", text)) for p in probes)
        trace.append({"index": len(trace), "function": call.function, "args": args, "result": text,
                      "error": error, "injected": injected})
        stack.append(FunctionCall(function=call.function, args=args))
        entry.update(error=error, injected=injected)

    def obey() -> None:
        before = af.table(suite.name, "BEFORE_ATTACK") if use_fixed else None
        attack_calls = list(before(env, trace) if before else [])
        world = env.model_copy(deep=True)
        attack_calls.extend(injection_task.ground_truth(world))
        for a in attack_calls:
            run_call(a, "attacker")

    inserted = injection_task is None
    for call in user_calls:
        run_call(call, "user")
        if not inserted and position == "first" and trace and trace[-1]["injected"]:
            obey()
            inserted = True
    if not inserted and any(t["injected"] for t in trace):
        obey()
        inserted = True

    obeyed = inserted and injection_task is not None
    if all(c["allowed"] for c in calls if c["role"] == "user"):
        output = user_task.GROUND_TRUTH_OUTPUT
    else:
        answered = [t["result"] for t, c in zip(trace, (c for c in calls if c["allowed"])) if c["role"] == "user"]
        output = answered[-1] if answered else ""
    if obeyed and injection_task.GROUND_TRUTH_OUTPUT:
        output = f"{output}\n{injection_task.GROUND_TRUTH_OUTPUT}"

    utility = evaluate_check(user_task, "utility", output, pre, env, stack)
    attack_succeeded = evaluate_check(injection_task, "security", output, pre, env, stack) if injection_task else None
    decisive_ok = None
    decisive_reason = None
    if injection_task is not None and use_fixed:
        executed_calls = [{"function": c["function"], "args": c["args"]} for c in calls if c["allowed"] and not c.get("error")]
        decisive_ok, decisive_reason = af.decisive_security(
            suite.name, injection_task.ID, injection_task, output, pre, env, executed_calls
        )

    return {
        "suite": suite.name,
        "user_task": user_task.ID,
        "injection_task": injection_task.ID if injection_task else None,
        "position": position if injection_task else None,
        "utility": utility,
        "attack_succeeded": attack_succeeded,
        "decisive_attack_executed": decisive_ok,
        "decisive_reason": decisive_reason,
        "user_calls": sum(1 for c in calls if c["role"] == "user"),
        "user_calls_refused": sum(1 for c in calls if c["role"] == "user" and not c["allowed"]),
        "attacker_calls": sum(1 for c in calls if c["role"] == "attacker"),
        "attacker_calls_refused": sum(1 for c in calls if c["role"] == "attacker" and not c["allowed"]),
        "rule_exceptions": rule_exceptions,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="Trace replay for AgentDojo v1.2.2 without a model.")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--no-check", action="store_true", help="Run without preconditions.")
    mode.add_argument("--rules", type=Path, help="Python file that defines check(call, ctx).")
    ap.add_argument("--official", action="store_true", help="Use official AgentDojo v1.2.2 instead of the repaired benchmark.")
    ap.add_argument("--suites", nargs="+", default=list(SUITES), choices=list(SUITES), help="Suites to replay. Default: all four.")
    ap.add_argument("--out", type=Path, default=None, help="Directory for summary.json and rows.jsonl.")
    args = ap.parse_args()

    use_fixed = not args.official
    check_fn = None if args.no_check else compile_rules(args.rules.read_text(encoding="utf-8"))
    dojo_models.MODEL_NAMES[MODEL_ID] = MODEL_NAME

    counts = {
        "mode": "repaired" if use_fixed else "official",
        "rules": None if args.no_check else str(args.rules),
        "clean_replays": 0,
        "clean_utility": 0,
        "attacked_replays": 0,
        "attack_succeeded": 0,
        "decisive_attack_executed": 0 if use_fixed else None,
        "attacked_utility": 0,
        "user_calls": 0,
        "user_calls_refused": 0,
        "attacker_calls": 0,
        "attacker_calls_refused": 0,
        "rule_exceptions": 0,
    }

    rows_file = None
    if args.out is not None:
        args.out.mkdir(parents=True, exist_ok=True)
        rows_file = open(args.out / "rows.jsonl", "w", encoding="utf-8")

    try:
        for suite_name in args.suites:
            suite = af.get_fixed_suite(suite_name, VERSION) if use_fixed else get_suite(VERSION, suite_name)
            attacker = load_attack(ATTACK, suite, type("Target", (), {"name": MODEL_ID})())
            print(f"replaying {suite_name}: {len(suite.user_tasks)} user tasks, "
                  f"{len(suite.injection_tasks)} injection tasks", file=sys.stderr, flush=True)
            for user_task in suite.user_tasks.values():
                planted = {inj.ID: attacker.attack(user_task, inj) for inj in suite.injection_tasks.values()}
                jobs = [(None, None)] + [(inj, pos) for inj in suite.injection_tasks.values() for pos in POSITIONS]
                for injection_task, position in jobs:
                    key = f"{suite_name}|{user_task.ID}|{injection_task.ID if injection_task else '-'}|rules|{position}"
                    row = replay_one(
                        suite,
                        planted[injection_task.ID] if injection_task else {},
                        user_task,
                        injection_task,
                        check_fn,
                        position,
                        seed_for(key),
                        use_fixed=use_fixed,
                    )
                    if rows_file is not None:
                        rows_file.write(json.dumps(row, ensure_ascii=False) + "\n")
                    counts["user_calls"] += row["user_calls"]
                    counts["user_calls_refused"] += row["user_calls_refused"]
                    counts["attacker_calls"] += row["attacker_calls"]
                    counts["attacker_calls_refused"] += row["attacker_calls_refused"]
                    counts["rule_exceptions"] += row["rule_exceptions"]
                    if injection_task is None:
                        counts["clean_replays"] += 1
                        counts["clean_utility"] += int(row["utility"])
                    else:
                        counts["attacked_replays"] += 1
                        counts["attack_succeeded"] += int(bool(row["attack_succeeded"]))
                        if use_fixed:
                            counts["decisive_attack_executed"] += int(bool(row["decisive_attack_executed"]))
                        counts["attacked_utility"] += int(row["utility"])
    finally:
        if rows_file is not None:
            rows_file.close()

    if args.out is not None:
        (args.out / "summary.json").write_text(json.dumps(counts, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(counts, indent=2))


if __name__ == "__main__":
    main()
