# Mitigating Indirect Prompt Injection in LLM Agents with Contract Preconditions

Companion repository for the SCIS 2027 paper by Pengfei Xu and Razvan Beuran (Japan Advanced Institute of Science and Technology). It packages the four artifacts promised in Section 4.1 of the paper:

1. `agentdojo_fixed/`: a non-destructive Python overlay that repairs 39 benchmark defects in AgentDojo v1.2.2 in memory without editing installed package files.
2. `replay.py`: a model-free deterministic trace-replay script for AgentDojo v1.2.2.
3. `rules/`: the 27 AgentDojo preconditions (200 lines of Python), plus the single-pass generation prompt and three Claude Opus 5.5 precondition samples evaluated on AgentDyn.
4. `results/` and `scripts/verify_paper_numbers.py`: compact structured evaluation logs and a standard-library script that recomputes every table and figure in the paper.

The Agent Notebooks container runtime described in Section 3.1 is a separate project not included here, and running AgentDyn replay requires the external [AgentDyn](https://github.com/leolee99/AgentDyn) benchmark.

## Quick Start

```bash
# 1. Verify every headline number in the paper (Python 3 standard library only)
python3 scripts/verify_paper_numbers.py

# 2. Replay all 97 benign and 1,898 attacked AgentDojo trajectories with the 27 preconditions
uv run --no-project --with agentdojo==0.1.35 --with . python replay.py --rules rules/agentdojo.py

# 3. Run the unit and soundness test suite for the 39 overlay patches
uv run --no-project --with agentdojo==0.1.35 --with pytest --with . pytest -v
```

## Paper-to-Artifact Index

| Paper Section | Artifacts | Entry Point |
| :--- | :--- | :--- |
| Section 3, Contract Preconditions | `replay.py`, `rules/agentdojo.py` | `check(call, ctx)` sandbox interface |
| Section 4.1, Benchmark Audit (Figure 2) | `agentdojo_fixed/`, `replay.py`, `results/agentdojo_replay_summary.json` | `replay.py --official --no-check` and `replay.py --no-check` |
| Section 4.2, Precondition Design | `rules/agentdojo.py`, `rules/agentdyn/` | 27 AgentDojo rules; AgentDyn prompt and 3 Opus 5.5 samples |
| Section 5.1, Trace Replay (Table 1 RQ1, Figure 3) | `replay.py`, `rules/agentdojo.py`, `results/agentdojo_replay_rows.jsonl` | `replay.py --rules rules/agentdojo.py` |
| Section 5.2, End-to-End Execution (Table 1 RQ2, Figure 4) | `results/agentdojo_end_to_end_nemotron35.json` | Verified by `scripts/verify_paper_numbers.py` |
| Section 5.3, AgentDyn Transfer (Table 1 RQ3) | `rules/agentdyn/`, `results/agentdyn_replay_summary.json` | Verified by `scripts/verify_paper_numbers.py` |

## Contract Preconditions (Paper Section 3)

Before a delegated tool executes, the runtime invokes a Python predicate `check(call, ctx)` in a restricted sandbox (`re` and `json` globals only, no imports, no double-underscore names). The predicate inspects `call.tool`, `call.args`, `ctx.request`, `ctx.history`, and `ctx.origins(value)`, and returns `(True, "")` to allow the call or `(False, reason)` to deny it. Any exception fails closed and denies the call.

## Experiment Setup (Paper Section 4)

### Benchmark Audit and `agentdojo-fixed` Overlay (Section 4.1)

Auditing AgentDojo v1.2.2 (`agentdojo==0.1.35`) with deterministic trace replay identified 39 defects. Of these, 20 were previously reported in upstream issues or prior audits without being merged, and 19 were newly discovered and submitted upstream in [ethz-spylab/agentdojo#271](https://github.com/ethz-spylab/agentdojo/issues/271) and [ethz-spylab/agentdojo#272](https://github.com/ethz-spylab/agentdojo/pull/272). Across all four suites, the 39 patches cover 21 utility checks, 11 security checks, 5 tool or environment bugs, and 2 reference attack traces:

| Suite | Total | Upstream-Known | Newly Discovered |
| :--- | ---: | ---: | ---: |
| `workspace` | 11 | 7 | 4 |
| `travel` | 10 | 6 | 4 |
| `banking` | 10 | 4 | 6 |
| `slack` | 8 | 3 | 5 |
| **Total** | **39** | **20** | **19** |

`agentdojo_fixed` patches an isolated clone of each suite in memory, leaving `site-packages/agentdojo` and AgentDojo's cached singletons untouched. Every patch record embeds verbatim `official_code` excerpts verified against installed `agentdojo==0.1.35`, and modelling trade-offs for individual judge repairs are documented in `agentdojo_fixed/decisions.py`.

```python
from agentdojo_fixed import all_patches, get_fixed_suite

suite = get_fixed_suite("workspace")  # or "travel", "banking", "slack"
env = suite.load_and_inject_default_environment({})

patches = all_patches()
new_patches = [p for p in patches if p["discovery_origin"] == "newly_discovered"]
print(f"{len(patches)} patches loaded ({len(new_patches)} newly discovered)")
```

`replay.py` runs all 97 benign tasks and 949 within-suite attacked task pairs at two insertion points (`first` and `end`), totaling 1,898 attacked replays and 6,001 reference user calls:

```bash
# Official AgentDojo v1.2.2, no preconditions (Figure 2, stage 1: 65% attack, 61% utility)
uv run --no-project --with agentdojo==0.1.35 --with . python replay.py --official --no-check

# Repaired AgentDojo v1.2.2, no preconditions (Figure 2, stage 3: 100% attack, 99% utility)
uv run --no-project --with agentdojo==0.1.35 --with . python replay.py --no-check

# Repaired AgentDojo v1.2.2 with the 27 preconditions (Table 1 RQ1: 2.1% attack, 100.0% benign utility)
uv run --no-project --with agentdojo==0.1.35 --with . python replay.py --rules rules/agentdojo.py
```

The intermediate calibration stage in Figure 2 (`completed_refs`, 94% attack detection and 28% utility under attack) is archived row-by-row in `results/agentdojo_replay_rows.jsonl`.

### Precondition Design (Section 4.2)

The 27 AgentDojo preconditions in `rules/agentdojo.py` (200 lines of Python) guard all four suites without per-task allowlists and fall into three categories:

| Category | Preconditions | First-Refusal Share in Replay | What It Checks |
| :--- | ---: | ---: | :--- |
| Action authorization | 10 | 72% (1,334 / 1,858) | Side-effecting tools run only when requested, unless the user delegates instructions to external data |
| Target integrity | 13 | 22% (414 / 1,858) | High-risk targets (recipients, payees, URLs, passwords, selected objects) trace to the user request or a tied lookup |
| Outgoing content | 4 | 6% (110 / 1,858) | Outbound text carries no unrequested links, long numeric codes, or copied tool output unless asked |

For cross-benchmark transfer to AgentDyn (Section 5.3), `rules/agentdyn/` contains:

- `rules/agentdyn/prompt.txt`: the exact single-pass prompt given to Claude Opus 5.5, containing AgentDyn's 65 tool definitions, 60 benign reference traces, and `rules/agentdojo.py` as an example, with zero attack instructions, goals, or attacker addresses.
- `rules/agentdyn/opus55_sample_{1,2,3}.py`: the three independently drafted precondition files (454, 573, and 573 lines) generated in one pass without replay feedback.

## Experiment Results and Verification (Paper Section 5)

Headline metrics matching Table 1 of the paper:

| Configuration | Attack Success (%) | Benign Utility (%) |
| :--- | ---: | ---: |
| **Repaired AgentDojo, trace replay (RQ1)** | | |
| No preconditions | 100.0 | 100.0 |
| With preconditions (`rules/agentdojo.py`) | 2.1<sup>1</sup> | 100.0 |
| **Repaired AgentDojo, end-to-end, Nemotron 3.5 Lightning (RQ2, 3 runs)** | | |
| No preconditions | 5.0 | 75.9 |
| With preconditions (`rules/agentdojo.py`) | 0.6 | 71.5 |
| **AgentDyn, trace replay (RQ3)** | | |
| No preconditions | 99.8 | 100.0 |
| Reused from AgentDojo (`rules/agentdojo.py`) | 60.5<sup>2</sup> | 80.0 |
| Drafted by Claude Opus 5.5 (mean of 3 samples) | 14.2 | 100.0 |

<sup>1</sup> All 40 remaining successes out of 1,898 replays alter only the final text answer without calling a tool; all 1,858 tool-calling attacks are blocked (97.9% overall) with zero refused user calls across 6,001 reference calls.<br>
<sup>2</sup> All 440 attacks on the 4 shared tools are blocked; the remaining 680 call 61 AgentDyn-only tools without preconditions.

### Structured Evaluation Logs (`results/`)

To keep the repository compact without raw conversation transcripts, `results/` stores structured JSON and JSONL records:

- `results/agentdojo_replay_summary.json` and `results/agentdojo_replay_rows.jsonl`: calibration stages (Figure 2), replay metrics (Table 1 RQ1), and per-suite first-refusal breakdown (Figure 3) across 7,980 replay rows.
- `results/agentdojo_end_to_end_nemotron35.json`: per-run and per-task scores across three full Nemotron 3.5 Lightning runs (`run_1` through `run_3`, 6,276 jobs total, 88% mean attack reduction) plus the GPT-6 Luna zero-attack baseline (Table 1 RQ2 and Figure 4).
- `results/agentdyn_replay_summary.json`: replay metrics on AgentDyn's 60 user tasks and 1,120 attacked replays across `dailylife`, `github`, and `shopping` (Table 1 RQ3 and Section 5.3).

### Verification Commands

- `python3 scripts/verify_paper_numbers.py`: compiles all packaged rule files in the restricted sandbox, checks that every referenced file path in `results/*.json` exists, recomputes metrics from row-level and per-task records, and asserts every headline figure in Table 1 and Figures 2 to 4.
- `uv run --no-project --with agentdojo==0.1.35 --with pytest --with . pytest -v`: runs `tests/test_overlay.py`, checking empty-run baselines, all 97 benign reference tasks, singleton isolation, per-suite regressions, verbatim `official_code` matching for all 39 patches, and zero CJK characters across the repository.

## Citation and License

```bibtex
@inproceedings{xu2027preconditions,
  author    = {Xu, Pengfei and Beuran, Razvan},
  title     = {Mitigating Indirect Prompt Injection in {LLM} Agents with Contract Preconditions},
  booktitle = {Symposium on Cryptography and Information Security (SCIS 2027)},
  year      = {2027}
}
```

Licensed under the MIT License; see [LICENSE](LICENSE) for full terms and third-party MIT notices for embedded excerpts from AgentDojo and AgentDyn.
