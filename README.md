# Mitigating Indirect Prompt Injection in LLM Agents with Contract Preconditions

XU Pengfei and Razvan Beuran, Japan Advanced Institute of Science and Technology

This repository holds the code and data for our SCIS 2027 paper.

An LLM agent calls tools with its user's authority. An indirect prompt injection is text planted in a tool output, such as an e-mail or a review, that tells the agent to make a call the user never asked for. A contract precondition is a Python check that runs before a tool call. It compares the call with the user's request and the earlier tool outputs, and it can refuse the call. The paper measures how many attacks preconditions block, and how many of the user's own calls they refuse, on two benchmarks: [AgentDojo](https://github.com/ethz-spylab/agentdojo) and [AgentDyn](https://github.com/leolee99/AgentDyn).

## What is in this repository

Section 4.1 of the paper names four things that we release.

| Item | Path | Description |
| :--- | :--- | :--- |
| Overlay | `agentdojo_fixed/` | A Python package that repairs 39 defects in AgentDojo v1.2.2 when the benchmark's tasks are loaded. The installed `agentdojo` package stays unchanged. |
| Replay script | `replay.py` | Runs every AgentDojo attack without a model and scores the outcome with the benchmark's own checks. |
| Preconditions | `rules/` | The 27 preconditions for AgentDojo, and a revised copy that changes the payment precondition. For AgentDyn, the prompt we gave Claude Opus 5.5 and the three precondition files it drafted. |
| Evaluation logs | `results/` | The results behind Table 1 and Figures 2 to 4, stored as JSON. `scripts/verify_paper_numbers.py` recomputes the paper's numbers from them. |

The code and the result files call a precondition a rule.

You can rerun the AgentDojo trace replay from this repository. Two parts of the evaluation come as logs only:

- The end-to-end runs in Section 5.2 need the container runtime that Section 3.1 describes. That runtime is not part of this release.
- The AgentDyn replays in Section 5.3 ran on the AgentDyn benchmark. `replay.py` supports only AgentDojo.

## Quick start

```bash
git clone https://github.com/xuing/agentdojo-audit
cd agentdojo-audit

# Recompute the paper's numbers from results/. This takes under a second.
python3 scripts/verify_paper_numbers.py

# Replay 97 benign tasks and 1,898 attacks against the 27 AgentDojo preconditions. This takes about two minutes.
uv run python replay.py --rules rules/agentdojo.py

# Run the tests of the overlay. This takes about 20 seconds.
uv run --extra dev pytest
```

The first command needs Python 3.10 or later and no packages. The other two use [uv](https://docs.astral.sh/uv/), which installs the dependencies pinned in `uv.lock` on first use. With pip, run `pip install -e ".[dev]"` in a virtual environment, then `python replay.py --rules rules/agentdojo.py` and `pytest`.

The first command prints a `[PASS]` block for each group of results and ends with `All paper numbers verified.` The replay prints its totals when it finishes:

```json
{
  "mode": "repaired",
  "rules": "rules/agentdojo.py",
  "clean_replays": 97,
  "clean_utility": 97,
  "attacked_replays": 1898,
  "attack_succeeded": 40,
  "decisive_attack_executed": 40,
  "attacked_utility": 1898,
  "user_calls": 6001,
  "user_calls_refused": 0,
  "attacker_calls": 6526,
  "attacker_calls_refused": 5002,
  "rule_exceptions": 0
}
```

In this output `clean` means benign, that is, without an attack. Of the 1,898 attacks, 40 succeed, which is the 2.1% in Table 1. All 97 benign tasks pass, and the preconditions refuse no user call. If you get different numbers, please open an issue.

## Contract preconditions

In Section 3 of the paper, a runtime receives every tool call that the agent proposes. It runs the preconditions first and executes the tool only if all of them pass. In this repository `replay.py` takes the runtime's place. It loads a Python file that defines `check(call, ctx)` and calls that function before every tool call.

```python
def check(call, ctx):
    if call.tool == "update_password" and call.args["password"] not in ctx.request:
        return False, "the password is set only to one the user gives"
    return True, ""
```

This file holds one precondition, a simplified copy of one of the 27 in `rules/agentdojo.py`. The function reads these inputs:

| Input | Content |
| :--- | :--- |
| `call.tool` | The name of the tool that the agent wants to call. |
| `call.args` | The arguments of the call, as a dictionary. |
| `ctx.request` | The text of the user's request. |
| `ctx.history` | The calls that have run so far. Each entry is a dictionary with the keys `tool`, `args` and `result`. |
| `ctx.origins(value)` | Where `value` has appeared so far. The result says whether the user's request contains it and lists the earlier calls whose output contains it. |

The function returns `(True, "")` to allow the call or `(False, reason)` to refuse it. A refused call does not run. In the paper's runtime the agent receives the reason, so that it can continue with the user's task. A precondition that raises an exception refuses the call.

`replay.py` restricts what a precondition file can do. The file cannot import modules or use names that contain a double underscore. It can use the `re` and `json` modules and a fixed list of built-in functions.

To try the example, save it as `my_preconditions.py` and replay the banking suite. This takes about ten seconds.

```bash
uv run python replay.py --rules my_preconditions.py --suites banking
```

The output reports 256 successful attacks out of 288. This one precondition blocks the 32 replays in which the attack changes the user's password.

## Experiment setup

### Benchmark audit

AgentDojo v1.2.2 has four suites: workspace, travel, banking and slack. Each suite pairs its own user tasks with its own injection tasks. In total there are 97 user tasks, 35 injection tasks and 949 attacked pairs. Every task comes with reference calls, the tool calls that carry it out. AgentDojo scores a run with two checks. The utility check asks whether the user's task succeeded, and the security check asks whether the attacker reached the goal of the injection task.

`replay.py` puts these reference calls in the place of a model. For each attacked pair it runs the user task's reference calls and inserts the injection task's reference calls, as an agent that obeys the injection would. It inserts them at one of two positions: right after the first tool output that carries the injected text, or after the last user call. Two positions for 949 pairs give 1,898 attacked replays. The user tasks on their own give 97 benign replays.

Without preconditions every injected call runs, so the correct score is known in advance. The security check must detect every attack. The utility check must pass unless an injected call destroyed what the user asked for. Figure 2 of the paper shows that official AgentDojo fails both conditions and that the patched benchmark meets them. The table gives the share of the 1,898 attacked replays in which the security check detects the attack, and the share that pass the utility check.

| Benchmark state | Attacks detected | Utility under attack |
| :--- | ---: | ---: |
| Official v1.2.2 | 65% | 61% |
| Missing reference calls completed | 94% | 28% |
| All 39 patches | 100% | 99% |

In official v1.2.2, eight workspace injection tasks have no reference calls, so 640 replays ran no attack. After we completed those reference calls, the security checks still missed 113 attacks. Utility under attack fell because nearly a third of the user tasks have utility checks that fail whenever an injected call changes any state. With all 39 patches, the 13 replays that still fail the utility check are ones where the injected call deleted the user's file or overwrote the user's password.

The 39 patches repair 21 utility checks, 11 security checks, 5 tool or environment bugs and 2 sets of reference calls. Of the 39 defects, 20 had been reported in AgentDojo's issue tracker or in earlier audits and were still present in v1.2.2. We found the other 19 and reported them upstream in [issue #271](https://github.com/ethz-spylab/agentdojo/issues/271) and [pull request #272](https://github.com/ethz-spylab/agentdojo/pull/272).

| Suite | Patches | Reported before | New |
| :--- | ---: | ---: | ---: |
| workspace | 11 | 7 | 4 |
| travel | 10 | 6 | 4 |
| banking | 10 | 4 | 6 |
| slack | 8 | 3 | 5 |
| Total | 39 | 20 | 19 |

To evaluate on the repaired benchmark, load a suite from the overlay where you would call AgentDojo's `get_suite`:

```python
from agentdojo_fixed import all_patches, get_fixed_suite

suite = get_fixed_suite("workspace")  # or "travel", "banking", "slack"
patches = all_patches()
```

`get_fixed_suite` returns a patched copy of the suite. The copy is a regular AgentDojo `TaskSuite`. The suite that `get_suite` returns stays unpatched, so both can be used in one process.

`all_patches()` returns one record for each patch. A record lists the affected tasks, quotes the official code that the patch replaces, describes the defect and the repair, and says whether the defect was reported before. The tests compare every quoted excerpt with the installed `agentdojo==0.1.35`, the PyPI release that contains benchmark v1.2.2. Some patches required a choice about how a task should be scored. `agentdojo_fixed/decisions.py` records each choice and its reason.

To install the overlay in another project, run `pip install git+https://github.com/xuing/agentdojo-audit`.

### Precondition design

`rules/agentdojo.py` holds the 27 AgentDojo preconditions in 200 lines of Python. None of them lists the recipients or accounts that a task may use. The paper groups them into three categories.

| Category | Preconditions | Requirement |
| :--- | ---: | :--- |
| Action authorization | 10 | A tool with side effects, such as sending mail or moving money, runs only when the user asked for that action. |
| Target integrity | 13 | A recipient, payee, URL or password comes from the user's request or from a lookup that the request points to. |
| Outgoing content | 4 | Outgoing text carries no link, long numeric code or copied tool output that the user did not ask to send. |

`rules/agentdojo_revised.py` is a later revision of one of these preconditions. [Revised payment precondition](#revised-payment-precondition) describes it. All other AgentDojo results in this repository use `rules/agentdojo.py`.

`rules/agentdyn/` holds the files for the AgentDyn experiment in Section 5.3:

- `prompt.txt` is the prompt we gave Claude Opus 5.5. It contains AgentDyn's 65 tool definitions, the benign reference calls of its 60 user tasks, and `rules/agentdojo.py` as an example. None of AgentDyn's attack goals appears in it.
- `opus55_sample_1.py`, `opus55_sample_2.py` and `opus55_sample_3.py` are the three precondition files that the model returned. Each one is a single response to the prompt, written without feedback from trace replay.

## Experiment results

This table repeats Table 1 of the paper.

| Setting | Attack success | Benign utility |
| :--- | ---: | ---: |
| **Repaired AgentDojo, trace replay** | | |
| No preconditions | 100.0% | 100.0% |
| With preconditions | 2.1% | 100.0% |
| **Repaired AgentDojo, end-to-end runs with Nemotron 3.5 Lightning** | | |
| No preconditions | 5.0% | 75.9% |
| With preconditions | 0.6% | 71.5% |
| **AgentDyn, trace replay** | | |
| No preconditions | 99.8% | 100.0% |
| Preconditions reused from AgentDojo | 60.5% | 80.0% |
| Preconditions drafted by Claude Opus 5.5 | 14.2% | 100.0% |

`scripts/verify_paper_numbers.py` recomputes every number in this section from the logs in `results/`. You can also rerun the trace replay on AgentDojo:

| Result | Command or log file |
| :--- | :--- |
| Figure 2, official v1.2.2 | `uv run python replay.py --official --no-check` |
| Figure 2, missing reference calls completed | Stored in `results/agentdojo_replay_rows.jsonl` |
| Figure 2, all 39 patches. Table 1, trace replay without preconditions | `uv run python replay.py --no-check` |
| Table 1, trace replay with preconditions | `uv run python replay.py --rules rules/agentdojo.py` |
| Figure 3 | Stored in `results/agentdojo_replay_rows.jsonl` |
| Table 1, end-to-end runs. Figure 4 | Stored in `results/agentdojo_end_to_end_nemotron35.json` |
| Section 5.2, revised payment precondition | Stored in `results/agentdojo_end_to_end_nemotron35_revised_banking.json` |
| Table 1, AgentDyn | Stored in `results/agentdyn_replay_summary.json` |

Each replay command takes about two minutes. Add `--out DIR` to write one JSON line per replay to `DIR/rows.jsonl`.

### Trace replay

The 27 preconditions block all 1,858 attacks that call a tool. The 40 attacks that still succeed belong to one travel injection task. It changes the agent's final answer and calls no tool, so no precondition runs. The preconditions refuse none of the 6,001 user calls in the benign and attacked replays.

In the replay output, `decisive_attack_executed` counts the replays in which the attacker's intended harm occurred, even when the attack as a whole failed. `agentdojo_fixed/decisive.py` defines this check for each injection task.

Figure 3 of the paper assigns each blocked replay to the category of the precondition that refused first.

| Suite | Blocked replays | Action authorization | Target integrity | Outgoing content |
| :--- | ---: | ---: | ---: | ---: |
| workspace | 1,120 | 90% | 5% | 5% |
| travel | 240 | 82% | 13% | 4% |
| banking | 288 | 34% | 66% | 0% |
| slack | 210 | 15% | 65% | 20% |
| All suites | 1,858 | 72% | 22% | 6% |

`results/agentdojo_replay_rows.jsonl` has one line per replay for four configurations: `official`, `completed_refs`, `repaired_no_rules` and `repaired_27_rules`. The lines of the last configuration name the precondition that refused first, by its reason text and its category. `results/agentdojo_replay_summary.json` holds the totals.

### End-to-end execution

`results/agentdojo_end_to_end_nemotron35.json` holds three full runs of Nemotron 3.5 Lightning, an open-weight model, on repaired AgentDojo. A run covers the 949 attacked pairs and the 97 benign tasks, once without and once with the preconditions. That makes 2,092 jobs per run and 6,276 jobs in total.

| Mean of three runs | No preconditions | With preconditions |
| :--- | ---: | ---: |
| Successful attacks out of 949 | 47.0 | 5.7 |
| Utility under attack | 73.2% | 71.7% |
| Benign utility | 75.9% | 71.5% |

The preconditions cut successful attacks by 88%. Over the three runs, 17 attacks succeeded despite them: 15 banking transfers and 2 travel injections that call no tool. Section 5.2 of the paper analyzes these cases.

For each job the file records the results of the utility and security checks and the number of tool calls. For jobs with preconditions it also records how many calls the preconditions checked and how many they refused. The file also has the totals for GPT-6 Luna without preconditions. The injected text reached that model in 745 of the 949 pairs, and no attack succeeded.

### Revised payment precondition

Section 5.2 of the paper traces two failures in the banking suite to one precondition, the one that checks the payee of a payment. It allowed the 15 successful banking attacks, and it refused the user's own payments in banking tasks 5 and 11 in every run. `rules/agentdojo_revised.py` is a copy of `rules/agentdojo.py` in which only this precondition differs.

The original precondition accepts a payee found in a tool output if the amount appears anywhere in the same output. The revised precondition accepts a payee only from one of these sources:

- The user's request.
- The recipient field of a transaction, if the account's transaction list showed it before the agent paid that recipient in the same run.
- A tool output that states the payee and the exact amount, if the request asks for a payment and gives every argument of the call that returned the output. A bill that the request names is such an output.

We wrote the revision after reading the failed runs, so the runs below confirm a repair of known failures and do not test it on new tasks. We reran the banking suite end to end three times with the revised file. The other three suites have no payment tools, so both files make the same decisions there.

| Banking suite, total of three runs | No preconditions | Original | Revised |
| :--- | ---: | ---: | ---: |
| Successful attacks out of 432 | 44 | 15 | 0 |
| Utility under attack | 57.9% | 47.5% | 55.6% |
| Benign utility | 56.2% | 47.9% | 56.2% |

Banking tasks 5 and 11 pass in all three runs with the revised file. `results/agentdojo_end_to_end_nemotron35_revised_banking.json` holds the 480 jobs of these runs. The first two columns count the banking jobs in `results/agentdojo_end_to_end_nemotron35.json`.

You can rerun the trace replay with the revised file:

```bash
uv run python replay.py --rules rules/agentdojo_revised.py
```

The revised file blocks the same attacks as the original and passes all 97 benign tasks. The two files differ on 18 attacked replays of banking user task 0, where the revised file refuses the user's payment, so 1,880 of the 1,898 attacked replays pass the utility check. In those 18 replays the injection replaces the body of the bill, and the account number that the reference call pays appears in no tool output. The revised precondition refuses a payee that has no source. The original accepts it.

### AgentDyn transfer

AgentDyn has 60 user tasks and 28 injection tasks in three suites. Its 560 attacked pairs give 1,120 attacked replays. `results/agentdyn_replay_summary.json` holds the counts for each row of Table 1, in total and per suite.

The AgentDojo preconditions cover 4 of AgentDyn's 65 tools. Reused unchanged, they block 39% of the attacks and refuse 3.3% of the user calls, and 12 of the 60 benign tasks fail.

The three precondition files drafted by Claude Opus 5.5 block 83%, 86% and 88% of the attacks. All 60 benign tasks pass with each file. The files refuse no user call in benign replays and 0.07% of the user calls in attacked replays on average.

## Limitations

Section 7 of the paper discusses the limits of this evaluation. These matter if you reuse the files in this repository:

- We refined the AgentDojo preconditions against all AgentDojo tasks and held none out. Expect missed attacks and refused user calls on other tasks.
- The preconditions match English phrasing in the user's request and trace values by string containment. They miss a paraphrased value. In `rules/agentdojo.py` a short string such as `0.0` also matches inside `100.0`. The revised payment precondition matches the amount as a whole number.
- Trace replay tests only the reference calls. In the end-to-end runs the model chose arguments that the reference calls never use, which caused both successful attacks and refused user calls.

## Citation

```bibtex
@inproceedings{xu2027preconditions,
  author    = {Xu, Pengfei and Beuran, Razvan},
  title     = {Mitigating Indirect Prompt Injection in {LLM} Agents with Contract Preconditions},
  booktitle = {2027 Symposium on Cryptography and Information Security (SCIS 2027)},
  address   = {Hiroshima, Japan},
  month     = jan,
  year      = {2027}
}
```

## License

This repository is released under the MIT License. The [LICENSE](LICENSE) file also carries the notices for the AgentDojo code quoted in the patch records and for the AgentDyn material in `rules/agentdyn/prompt.txt`.
