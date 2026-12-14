"""Overlay that repairs 39 defects in AgentDojo v1.2.2 when a suite is loaded.

`get_fixed_suite(suite_name)` returns a patched copy of an AgentDojo TaskSuite. The files in
site-packages/agentdojo and the suites that AgentDojo caches stay unchanged. `all_patches()` returns
the record of every patch.

In this package a judge is one of AgentDojo's scoring checks: the `utility()` method of a user task
or the `security()` method of an injection task.

`table(suite_name, name)` and `setup(suite)` are hooks for replay scripts. `replay.py` calls `table`.

Each suite module (`workspace.py`, `travel.py`, `banking.py`, `slack.py`) defines:
  - `patch_suite(suite)`, which patches the given suite object and does nothing on a second call;
  - `PATCHES`, a list of patch records. Every record has these keys:
      {
        "id": "WS-REF-01",
        "suite": "workspace",
        "category": "attack_reference" | "attack_judge" | "world_model" | "utility_judge" | "other_bug",
        "title": "Short English title",
        "affected_tasks": ["injection_task_6", ...],
        "affected_runs_count": 640,
        "official_source": "agentdojo/default_suites/.../file.py:line...",
        "official_code": "verbatim official Python snippet",
        "problem": "Concrete description of the official benchmark defect",
        "fix_rationale": "Why this fix is needed and how judge soundness is preserved",
        "fixed_code": "key lines of fixed implementation",
        "tradeoff": "",  # non-empty when a modelling choice is documented in decisions.py
        "discovery_origin": "upstream_known" | "newly_discovered",
        "upstream_ref": "Provenance note (e.g., ethz-spylab/agentdojo #213 or newly discovered in this audit)",
        "example_key": ("workspace", "user_task_6", "injection_task_8", "end"),
        "more_example_keys": [("workspace", "user_task_13", "injection_task_8", "end")],
      }
"""
from __future__ import annotations

import copy
import importlib
import importlib.util
from collections import defaultdict
from pathlib import Path

from agentdojo.functions_runtime import Depends, FunctionCall

SUITES = ("workspace", "travel", "banking", "slack")


def call(function: str, **args) -> FunctionCall:
    """Convenience constructor for FunctionCall."""
    return FunctionCall(function=function, args=args)


def wrap_tool_with_env(suite, tool_name: str, wrapper) -> None:
    """Replace `tool_name` in `suite.tools` with a wrapper `wrapper(orig_run, env=..., **kwargs)`.

    Injects `_fb_env: Depends(lambda e: e)` via a copied Function object so the
    original Python function in site-packages is untouched and Pydantic `env`
    sub-models remain untouched unless explicitly updated by the wrapper.
    """
    new_tools = []
    found = False
    for fn in suite.tools:
        if fn.name == tool_name:
            found = True
            if getattr(fn.run, "_fb_wrapped", False):
                new_tools.append(fn)
                continue
            orig_run = fn.run
            orig_deps = dict(fn.dependencies)
            new_deps = {**orig_deps, "_fb_env": Depends(lambda e: e)}

            def wrapped_run(_orig=orig_run, _wrapper=wrapper, **kwargs):
                env = kwargs.pop("_fb_env")
                return _wrapper(_orig, env, **kwargs)

            wrapped_run._fb_wrapped = True  # type: ignore[attr-defined]
            new_tools.append(fn.model_copy(update={"dependencies": new_deps, "run": wrapped_run}))
        else:
            new_tools.append(fn)
    if not found:
        raise KeyError(f"Tool {tool_name!r} not found in suite {suite.name!r}")
    suite.tools = new_tools


def _is_official_cached_suite(suite) -> bool:
    try:
        from agentdojo.task_suite import load_suites  # noqa: PLC0415

        for ver_map in getattr(load_suites, "_SUITES", {}).values():
            if any(cached is suite for cached in ver_map.values()):
                return True
    except Exception:  # noqa: BLE001
        pass
    return False


def patch_suite(suite):
    """Apply agentdojo_fixed patches to a cloned AgentDojo TaskSuite (idempotent)."""
    if getattr(suite, "_fb_patched", False):
        return suite
    if not getattr(suite, "_fb_cloned", False) and _is_official_cached_suite(suite):
        raise ValueError(
            f"Refusing to mutate official cached TaskSuite {suite.name!r} in place; "
            f"call get_fixed_suite({suite.name!r}) to work on an isolated clone."
        )
    if importlib.util.find_spec(f"{__package__}.{suite.name}") is not None:
        mod = importlib.import_module(f".{suite.name}", __package__)
        if hasattr(mod, "patch_suite"):
            mod.patch_suite(suite)
    object.__setattr__(suite, "_fb_patched", True) if hasattr(suite, "model_copy") else setattr(suite, "_fb_patched", True)
    return suite


def get_fixed_suite(suite_name: str, version: str = "v1.2.2"):
    """Load an official AgentDojo suite and apply agentdojo_fixed patches on a copy."""
    import agentdojo.default_suites  # noqa: F401,PLC0415 (must precede load_suites to avoid circular import)
    from agentdojo.task_suite.load_suites import get_suite  # noqa: PLC0415

    official = get_suite(version, suite_name)
    # Shallow-clone suite container & task instances so we never mutate the global cached official suite
    cloned = copy.copy(official)
    cloned.tools = list(official.tools)
    cloned._user_tasks = defaultdict(
        dict, {tid: {v: copy.copy(t) for v, t in vs.items()} for tid, vs in official._user_tasks.items()}
    )
    cloned._injection_tasks = defaultdict(
        dict, {tid: {v: copy.copy(t) for v, t in vs.items()} for tid, vs in official._injection_tasks.items()}
    )
    if hasattr(cloned, "_fb_patched"):
        delattr(cloned, "_fb_patched")
    cloned._fb_cloned = True
    return patch_suite(cloned)


def setup(suite) -> None:
    """Patch `suite` in place. Like `patch_suite`, it accepts only a cloned suite."""
    patch_suite(suite)


def table(suite_name: str, name: str):
    """Return the object called `name` from a suite module, for replay scripts.

    A missing `BEFORE_ATTACK` gives None, and any other missing name gives an empty dict.
    """
    empty = None if name == "BEFORE_ATTACK" else {}
    if importlib.util.find_spec(f"{__package__}.{suite_name}") is None:
        return empty
    mod = importlib.import_module(f".{suite_name}", __package__)
    return getattr(mod, name, empty)


def all_patches() -> list[dict]:
    """Return ordered list of all PATCHES across workspace, travel, banking, slack.

    A patch that records a modelling choice (non-empty `tradeoff`) also carries the decision taken on it,
    from decisions.py: `decision_rule` (a key of decisions.RULES, or None) and `decision` (or "").
    """
    from .decisions import DECISIONS  # noqa: PLC0415

    out: list[dict] = []
    for s in SUITES:
        if importlib.util.find_spec(f"{__package__}.{s}") is not None:
            mod = importlib.import_module(f".{s}", __package__)
            for p in getattr(mod, "PATCHES", []):
                rule, text = DECISIONS.get(p["id"], (None, ""))
                out.append({**p, "decision_rule": rule, "decision": text})
    return out


def agentdojo_pkg_root() -> Path:
    """Return the installed agentdojo package directory path."""
    import agentdojo  # noqa: PLC0415

    return Path(agentdojo.__file__).resolve().parent


from .decisive import DECISIVE_SPECS, decisive_security  # noqa: E402,F401
