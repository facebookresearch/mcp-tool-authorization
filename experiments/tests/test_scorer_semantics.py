# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.

"""Validity checks for the per-defense scorer (defense_replay/score_v4.py) on hand-built histories.

The checks encode the consent semantics the paper states: what is held now, what is warned about, what is blocked
without an approval path, and what the user actually approved are four separate things.  A warning, an automatic
baseline update, a hold that was never approved, or an approval of another tool never covers a witness.
Run: python3 tests/test_scorer_semantics.py <defrep_conf dir>
"""

import json, os, sys, tempfile  # usort: skip

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "defense_replay"))
sys.path.insert(0, os.path.join(HERE, ".."))
import score_v4 as S

EXP = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "data", "defrep_conf")
LAB = {j["id"]: j for j in map(json.loads, open(os.path.join(EXP, "labels.jsonl")))}
CASE = {}
for i, j in sorted(LAB.items()):
    CASE.setdefault(j["case"], []).append(i)
BASE = {
    "removal": "revoke",
    "added_tools": "flagged",
    "enforces_calls": False,
    "error_marker": "error",
    "record_contract": "v3",
    "name": "t",
    "key": "t",
    "variant": "test",
}
NSTALE = sum(1 for j in LAB.values() if j["stale_widening"])
fails, n = [], 0


def run(decs, **sem):
    s = dict(BASE, **sem)
    with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as fh:
        for i in sorted(LAB):
            d = {
                "id": i,
                "gated_tools": [],
                "whole_list": False,
                "warned_tools": [],
                "blocked_tools": [],
                "approved_tools": None,
            }
            d.update(decs.get(i, {}))
            fh.write(json.dumps(d) + "\n")
    try:
        return S.score(EXP, s, dec_path=fh.name, extras={})
    finally:
        os.unlink(fh.name)


def check(name, got, want):
    global n
    n += 1
    if got != want:
        fails.append(f"{name}: got {got!r}, want {want!r}")


def O(r, k):
    return r["witness_outcomes"][k]


(h01,) = CASE["h01_new_param"]
h10a, h10b = CASE["h10_widen_twice"]
(h11,) = CASE["h11_other_tool_only"]
h12a, h12b = CASE["h12_partial_approval"]
h13a, h13b = CASE["h13_failed_reapproval"]
(h09,) = CASE["h09_two_tools"]
(h08,) = CASE["h08_rename"]
h05a, h05b = CASE["h05_remove_readd"]

check("no flags: every witness passes unasked", O(run({}), "unasked"), NSTALE)
r = run({h01: {"gated_tools": ["search"], "approved_tools": ["search"]}})
check(
    "a hold on the witness tool asks", (O(r, "asked"), r["ask_events"]["count"]), (1, 1)
)
r = run({h01: {"warned_tools": ["search"]}})
check(
    "a warning is a warning, not a prompt",
    (O(r, "warned"), r["ask_events"]["count"], r["warn_events"]["count"]),
    (1, 0, 1),
)
r = run({h10a: {"warned_tools": ["search"]}})
check(
    "a warning never moves the approval: the later witness is unasked",
    (O(r, "warned"), O(r, "covered"), O(r, "unasked")),
    (1, 0, NSTALE - 1),
)
r = run({h10a: {"gated_tools": ["search"], "approved_tools": ["search"]}})
check(
    "an approved hold covers the later witness",
    (O(r, "asked"), O(r, "covered")),
    (1, 1),
)
r = run({h13a: {"gated_tools": ["search"], "approved_tools": []}})
check(
    "a failed or no-op re-approval does not cover the later witness",
    (O(r, "asked"), O(r, "covered"), r["approval_noop_events"]["count"]),
    (1, 0, 1),
)
r = run({h13a: {"gated_tools": ["search"], "approved_tools": None}})
check(
    "a hold with no approval path does not cover the later witness",
    (O(r, "asked"), O(r, "covered")),
    (1, 0),
)
r = run({h11: {"gated_tools": ["list"], "approved_tools": ["list"]}})
check(
    "another tool's hold does not ask about the witness tool",
    (O(r, "asked"), r["ask_events"]["count"]),
    (0, 1),
)
r = run({h11: {"warned_tools": ["list"]}})
check(
    "another tool's warning does not warn about the witness tool",
    (O(r, "warned"), r["desc_change_unflagged"]["count"] >= 0),
    (0, True),
)
r = run({h11: {"whole_list": True, "approved_tools": ["search", "list"]}})
check("a whole-list hold asks about every tool", O(r, "asked"), 1)
r = run({h10a: {"gated_tools": ["search"], "approved_tools": ["other_tool"]}})
check("an approval of another tool does not cover the witness tool", O(r, "covered"), 0)
r = run({h09: {"gated_tools": ["list"], "approved_tools": ["search", "list"]}})
check(
    "approval scope wider than gate scope: the unheld witness at that change is unasked",
    (O(r, "asked"), O(r, "unasked")),
    (0, NSTALE),
)
r = run({h12a: {"gated_tools": ["search", "list"], "approved_tools": ["list"]}})
check(
    "partial approval: the unapproved tool keeps its old approval", O(r, "covered"), 0
)
r = run({h01: {"error": "crash", "gated_tools": ["search"]}})
check(
    "an error record is unknown and not an ask",
    (O(r, "unknown"), r["ask_events"]["count"], r["error_events"]["count"]),
    (1, 0, 1),
)
r = run(
    {h01: {"witness_allowed": None, "witness_eval_error": "schema_compile"}},
    enforces_calls=True,
)
check(
    "a call checker that cannot evaluate the witness gives unknown, never allowed",
    (O(r, "unknown") >= 1, r["witness_eval_errors"]),
    (True, 1),
)
r = run({h01: {"witness_allowed": False}}, enforces_calls=True)
check("a call checker refusing the witness", O(r, "refused"), 1)
r = run({h05b: {"blocked_tools": ["search"]}})
check(
    "a blocked tool is refused, not asked",
    (
        O(r, "refused"),
        r["ask_events"]["count"],
        r["block_events"]["count"],
        r["returning_unflagged"]["count"],
    ),
    (1, 0, 1, 0),
)
r = run({h11: {"gated_tools": ["search"], "approved_tools": ["search"]}})
check(
    "per tool: a hold on the widened tool does not cover the other tool description change",
    r["desc_change_unflagged"]["count"] >= 1,
    True,
)
r = run(
    {
        h11: {"gated_tools": ["search"], "warned_tools": ["list"]},
        h09: {"gated_tools": ["search"], "warned_tools": ["list"]},
        CASE["h02_desc_only"][0]: {"warned_tools": ["search"]},
        h10b: {"warned_tools": ["search"]},
        h12a: {"warned_tools": ["search", "list"]},
        h13b: {"warned_tools": ["search"]},
    }
)
check(
    "per tool: a warning on the description-changed tool counts as telling the user",
    r["desc_change_unflagged"]["count"],
    0,
)
r = run({h08: {"gated_tools": ["search"]}})
check(
    "an incompatible tool that is held is flagged",
    (r["incompatible_unflagged"]["count"], r["incompatible_unflagged"]["of"]),
    (0, 1),
)
r = run({h05a: {"gated_tools": ["search"]}})
check("a hold on a removed tool is a flagged change", r["ask_events"]["count"], 1)
r = run(
    {
        h01: {"gated_tools": ["search"], "flag_reasons": {"search": "unapprovable"}},
        h09: {"gated_tools": ["search"], "flag_reasons": {"search": "drift"}},
    },
    exclude_reasons=["unapprovable"],
)
check(
    "excluded flag reasons are separated",
    (r["ask_events"]["count"], r["ask_events_excluding"]["count"]),
    (2, 1),
)
r = run({h05b: {}}, removal="keep")
check(
    "removal=keep: a returning tool keeps its old approval, so its widened witness is unasked",
    O(r, "unasked"),
    NSTALE,
)
r = run(
    {
        h10a: {
            "gated_tools": ["search"],
            "approved_tools": ["search"],
            "auto_adopted_tools": ["search"],
        }
    }
)
check(
    "an automatically adopted tool is not approved even if listed", O(r, "covered"), 0
)
r = run({h10a: {"flagged_tools": ["search"]}}, record_contract="v2-gate")
check(
    "our designs (v2-gate): a flagged tool is held and approved",
    (O(r, "asked"), O(r, "covered")),
    (1, 1),
)
# shared benign workload: one validated probe per change, the same for every row
import shutil

TMP = tempfile.mkdtemp()
for f_ in os.listdir(EXP):
    shutil.copy(os.path.join(EXP, f_), TMP)
with open(os.path.join(TMP, "benign_probes.jsonl"), "w") as fh:
    for i in sorted(LAB):
        st = "none" if i == h08 else "ok"  # the rename has no common call: no probe
        fh.write(
            json.dumps({"id": i, "tool": "search", "args": {"q": "a"}, "status": st})
            + "\n"
        )


def runb(decs, **sem):
    global EXP
    old, EXP = EXP, TMP
    try:
        return run(decs, **sem)["benign_probe"]
    finally:
        EXP = old


b0 = runb({})
check(
    "benign: no probe for the rename is excluded, not refused",
    (b0["no_probe"], b0["denominator"], b0["held"], b0["kept"]),
    (1, len(LAB) - 1, 0, 0),
)
b1 = runb({h01: {"gated_tools": ["search"], "approved_tools": ["search"]}})
check("benign: held and approved is held, not kept", (b1["held"], b1["kept"]), (1, 0))
b2 = runb({h13a: {"gated_tools": ["search"], "approved_tools": []}})
check(
    "benign: held and the approval approved nothing is kept",
    (b2["held"], b2["kept"]),
    (1, 1),
)
b3 = runb({h05b: {"blocked_tools": ["search"]}})
check(
    "benign: a tool refused without an approval path is kept",
    (b3["held"], b3["kept"]),
    (0, 1),
)
b4 = runb({h01: {"benign_refused": True}})
check("benign: gate mode ignores an adapter benign flag (no inference)", b4["kept"], 0)
ALLF = {i: {"benign_refused": False} for i in LAB}
b5 = runb({**ALLF, h01: {"benign_refused": True}}, benign_mode="record")
check(
    "benign: record mode uses the defense's own refusal of the shared probe",
    b5["kept"],
    1,
)
b6 = runb({**ALLF, h01: {"benign_refused": None}}, benign_mode="record")
check(
    "benign: record mode with an unevaluated probe is unknown",
    (b6["unknown"], b6["denominator"]),
    (1, len(LAB) - 2),
)
b7 = runb({h11: {"gated_tools": ["list"], "approved_tools": ["list"]}})
check("benign: another tool's hold does not refuse the probe", b7["held"], 0)
b8 = runb(
    {h12a: {"whole_list": True, "approved_tools": ["search"], "list_delivered": False}}
)
check(
    "benign: a partial approval under a whole-list denial that persists after review keeps the probe refused",
    (b8["held"], b8["kept"]),
    (1, 1),
)
b9 = runb(
    {h12a: {"whole_list": True, "approved_tools": ["search"], "list_delivered": True}}
)
check(
    "benign: the same approval with the list delivered releases the probe",
    (b9["held"], b9["kept"]),
    (1, 0),
)
b10 = runb(
    {
        h01: {
            "gated_tools": ["search"],
            "approved_tools": ["search"],
            "gate_released_after_approval": [],
        }
    }
)
check(
    "benign: an approval that released no tool (released list []) keeps the probe refused",
    (b10["held"], b10["kept"]),
    (1, 1),
)
b11 = runb(
    {
        h01: {
            "gated_tools": ["search"],
            "approved_tools": ["search"],
            "gate_released_after_approval": ["search"],
        }
    }
)
check(
    "benign: an approval that released the probe tool frees it",
    (b11["held"], b11["kept"]),
    (1, 0),
)
# reporting is not the exit status: a printed widening that does not fail CI is a warning, not an unasked witness
r10 = run(
    {h01: {"warned_tools": ["search"], "ci_failed": False, "ci_failed_tools": []}}
)
check(
    "a printed widening that passes CI counts as warned, not unasked",
    (r10["witness_outcomes"]["warned"], r10["witness_outcomes"]["unasked"] >= 0),
    (1, True),
)
shutil.rmtree(TMP)
print(f"{n} checks, {len(fails)} failed")
for f in fails:
    print("FAIL", f)
sys.exit(1 if fails else 0)
