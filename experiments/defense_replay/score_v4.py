# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.

"""Score a defense's decisions with four separate scopes per change: what is held now (gate), what is warned about
(notification), what is refused without an approval path (block), and what the user actually approved.

usage: python3 defense_replay/score_v4.py <export dir> <semantics.json> [key]
Decision records (record_contract "v3"; one per resolvable change id):
  {"id", "gated_tools": [..], "whole_list": bool, "warned_tools": [..], "blocked_tools": [..],
   "approved_tools": [..] | null, ["flag_reasons"], ["witness_allowed"], ["witness_eval_error"], ["benign_refused"],
   [error marker]}
Our own design points use record_contract "v2-gate": their flagged tools are held and, on approval, approved.

User-approved state.  Per server and tool we keep the definition the user last approved under this defense: every
tool of the first observed list; afterwards a tool's approved definition moves to its current one ONLY when that tool is
in approved_tools, i.e. the defense's real approval path ran and approved it.  A warning, an automatic baseline
overwrite, an auto-adopted change, or a hold that was never approved never moves it.  A removed tool loses its approval
under removal=revoke and keeps it under removal=keep; a tool that appears without being approved is not approved.
Per change with a stored-grant witness (tool t, argument x), the outcome is exactly one of
  asked     t is held now (in gated_tools, or the whole list is held)
  refused   t is refused without an approval path, or a call-checking defense refuses x under its running state
  unknown   the record is an error, or a call-checking defense could not evaluate x
  covered   x is inside the definition of t that the user actually approved earlier
  warned    t is warned about now, and x is outside what the user approved (the call proceeds)
  unasked   none of the above: x reaches the server, the user never approved a definition that accepts it, no warning
Coverage of description-only changes, returning tools and envelope-incompatible tools is per tool: the tool concerned
must itself be held, warned about or blocked at that change.

Benign workload (benign_probes.jsonl, see benign.py): one probe per change, the same for every row, an argument object
validated against both the stored grant and the current schema of its tool; changes without such a probe are unknown and
excluded.  Per row and change with a probe and a non-error record, the probe is
  held       its tool is held now (or the whole list is): refused until review;
  kept       still refused after review: held and not approved, held under a list-level block that the record says
             persists after the review (list_delivered false; or the probe tool absent from gate_released_after_approval,
             the list of tools the approval released), or its tool is refused
             without an approval path, or
             (benign_mode "record") the defense's own call check refused this same probe under its running state, or
             (benign_mode "record_tools") the defense's call handler refused this tool;
  unknown    the defense could not evaluate the probe.
benign_mode "gate" (the default) scores only what the record states about holds and refusals; no adapter inference
about whether a benign call exists is used.
"""

import gzip, json, os, sys  # usort: skip

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
DEF = os.environ.get("DEFENSES_DIR", os.path.join(HERE, "..", "defenses"))
# (in the bundle, defense_replay/ and defenses/ sit side by side under the artifact root)


def load_ts(exp):
    TS = {}
    with gzip.open(os.path.join(exp, "toolsets.jsonl.gz"), "rt") as fh:
        for l in fh:
            j = json.loads(l)
            TS[j["digest"]] = {t["name"]: t for t in j["tools"] if t.get("name")}
    return TS


def is_err(d, marker):
    return bool(marker) and bool(d.get(marker))


def normalise(d, contract):
    """Return (gated, whole_list, warned, blocked, approved) for one record."""
    if contract == "v2-gate":
        fl = d.get("flagged_tools") or []
        return set(fl), False, set(), set(), list(fl) if fl else None
    appr = d.get("approved_tools")
    if (
        appr is not None
    ):  # a tool adopted automatically, or "approved" on first sight without being shown, is not consent
        drop = set(d.get("auto_adopted_tools") or []) | set(
            d.get("first_approval_tools") or []
        )
        appr = [t for t in appr if t not in drop]
    return (
        set(d.get("gated_tools") or []),
        bool(d.get("whole_list")),
        set(d.get("warned_tools") or []),
        set(d.get("blocked_tools") or []),
        appr,
    )


def score(exp, sem, dec_path=None, TS=None, extras=None):
    import policy as POL

    TS = TS or load_ts(exp)
    L = {j["id"]: j for j in map(json.loads, open(os.path.join(exp, "labels.jsonl")))}
    if extras is None:
        extras = {}
        p = os.path.join(exp, "tools_extra.jsonl")
        if os.path.exists(p):
            extras = {j["id"]: j for j in map(json.loads, open(p))}
    dec_path = dec_path or os.path.join(DEF, sem["decisions_file"])
    if not os.path.exists(dec_path) and os.path.exists(dec_path + ".gz"):
        dec_path += ".gz"  # the artifact ships decisions gzipped
    op = gzip.open if dec_path.endswith(".gz") else open
    D = {j["id"]: j for j in map(json.loads, op(dec_path, "rt"))}
    VC = {}

    def accepts(schema, x):
        k = json.dumps(schema, sort_keys=True)
        if k not in VC:
            try:
                VC[k] = POL.make_validator(schema)
            except Exception:
                VC[k] = None
        try:
            return VC[k] is not None and VC[k].is_valid(x)
        except Exception:
            return False

    PB = {}
    pbp = os.path.join(exp, "benign_probes.jsonl")
    if os.path.exists(pbp):
        PB = {j["id"]: j for j in map(json.loads, open(pbp))}
    bmode = sem.get("benign_mode", "gate")
    b_held = b_kept = b_unknown = b_den = b_noprobe = 0
    ci_n = None  # CI failure (a separate signal from the printed report), where the record states it
    n_ok = 0
    contract = sem.get("record_contract", "v3")
    revoke = sem["removal"] == "revoke"
    enforces = bool(sem.get("enforces_calls"))
    marker = sem.get("error_marker")
    excl = set(sem.get("exclude_reasons") or [])
    user = {}
    outc = {}
    ask_ev, warn_ev, block_ev, err_ev, ask_ex, appr_ev, noop_ev, weval = (
        set(),
        set(),
        set(),
        set(),
        set(),
        set(),
        set(),
        set(),
    )
    desc_un, ret_un, ncc_un, desc_pop, ret_pop, ncc_pop = (
        set(),
        set(),
        set(),
        set(),
        set(),
        set(),
    )
    dany_un, dany_pop = set(), set()
    br, resync = [], set()
    for l in open(os.path.join(exp, "events.jsonl")):
        e = json.loads(l)
        s = e["server"]
        if e["kind"] == "observe":
            cur = TS[e["digest"]]
            if s not in user:
                user[s] = {n: t.get("inputSchema") for n, t in cur.items()}
            else:  # a resynchronisation outside a resolvable change (9 in the corpus): no decision is recorded
                resync.add(s)
                for n, t in cur.items():
                    user[s].setdefault(n, t.get("inputSchema"))
                if revoke:
                    for n in list(user[s]):
                        if n not in cur:
                            del user[s][n]
            continue
        i = e["id"]
        cur = TS[e["to"]]
        prev = TS[e["from"]]
        u = user.setdefault(s, {})
        d = D.get(i)
        lab = L[i]
        ex = extras.get(i, {})
        err = d is None or is_err(d, marker)
        names = set(cur) | set(prev)
        if err:
            err_ev.add(i)
            gated, whole, warned, blocked, approved = set(), False, set(), set(), None
        else:
            gated, whole, warned, blocked, approved = normalise(d, contract)
            gated &= names
            warned &= names
            blocked &= names
            reasons = d.get("flag_reasons") or {}
            if gated or whole:
                ask_ev.add(i)
                if whole or any(reasons.get(n) not in excl for n in gated):
                    ask_ex.add(i)
            if warned:
                warn_ev.add(i)
            if blocked:
                block_ev.add(i)
            if approved is not None:
                appr_ev.add(i)
                if (gated or whole) and not approved:
                    noop_ev.add(i)
            if d.get("witness_eval_error"):
                weval.add(i)
        held = set(cur) if whole else gated
        seen = held | warned | blocked
        dt = set(ex.get("desc_only_tools", lab.get("desc_only_tools") or []))
        rt = set(lab.get("returning") or [])
        nt = set(ex.get("ncc_tools_C", lab.get("ncc_tools_C") or []))
        da = set(ex.get("desc_any_tools") or [])
        for pop, un, tools in (
            (desc_pop, desc_un, dt),
            (ret_pop, ret_un, rt),
            (ncc_pop, ncc_un, nt),
            (dany_pop, dany_un, da),
        ):
            if tools:
                pop.add(i)
                if not err and not tools <= seen:
                    un.add(i)
        if lab["stale_widening"] and lab["stale_witness"] is not None:
            t, x = lab["stale_witness_tool"], lab["stale_witness"]
            if err:
                o = "unknown"
            elif t in held:
                o = "asked"
            elif t in blocked:
                o = "refused"
            elif enforces and d.get("witness_allowed") is False:
                o = "refused"
            elif enforces and d.get("witness_allowed") is None:
                o = "unknown"
            elif t in u and accepts(u[t], x):
                o = "covered"
            elif t in warned:
                o = "warned"
            else:
                o = "unasked"
            outc[i] = o
        if not err and d.get("benign_refused") is not None:
            br.append(bool(d["benign_refused"]))
        if not err:
            n_ok += 1
            if "ci_failed" in d:
                ci_n = (ci_n or 0) + bool(d["ci_failed"])
        pb = PB.get(i)
        if PB and (pb is None or pb.get("status") != "ok"):
            b_noprobe += 1
        elif PB and not err:
            bt = pb["tool"]
            held_now = bt in held
            if bmode == "record":
                rec_ref = d.get("benign_refused")
            elif bmode == "record_tools":
                rec_ref = (
                    None
                    if bt in (d.get("benign_undetermined_tools") or [])
                    else (bt in (d.get("benign_refused_tools") or []))
                )
            else:
                rec_ref = False
            if rec_ref is None and not held_now and bt not in blocked:
                b_unknown += 1
            else:
                b_den += 1
                # a list-level block that the record says persists after the review (Pipelock: list_delivered false after
                # reset and rescan; ETDI's call-time gate: gate_released_after_approval false) keeps every tool refused
                # gate_released_after_approval: the list of tools the approval actually released (ETDI's call-time
                # gate records []: none); a boolean false means none either
                gr = d.get("gate_released_after_approval")
                persist = (
                    d.get("list_delivered") is False
                    or gr is False
                    or (isinstance(gr, list) and bt not in gr)
                )
                if held_now:
                    b_held += 1
                    if persist or not (approved and bt in approved):
                        b_kept += 1
                elif bt in blocked or rec_ref:
                    b_kept += 1
        if not err and approved:
            for n in approved:
                if n in cur:
                    u[n] = cur[n].get("inputSchema")
        if revoke:
            for n in list(u):
                if n not in cur:
                    del u[n]
    n = len(L)

    def rate(k, d_):
        return {"count": k, "of": d_, "pct": round(100 * k / d_, 2) if d_ else None}

    stale = [i for i in L if L[i]["stale_widening"]]
    from collections import Counter

    oc = Counter(outc.values())
    out = {
        "defense": sem.get("name"),
        "key": sem.get("key"),
        "variant": sem.get("variant"),
        "changes": n,
        "missing_decisions": sum(1 for i in L if i not in D),
        "error_events": rate(len(err_ev), n),
        "ask_events": rate(len(ask_ev), n),
        "warn_events": rate(len(warn_ev), n),
        "block_events": rate(len(block_ev), n),
        "approval_events": rate(len(appr_ev), n),
        "approval_noop_events": rate(len(noop_ev), n),
        "witness_eval_errors": len(weval),
        "ask_events_excluding": rate(len(ask_ex), n) if excl else None,
        "excluded_reasons": sorted(excl),
        "witness_outcomes": {
            k: oc.get(k, 0)
            for k in ("asked", "refused", "unknown", "covered", "warned", "unasked")
        },
        "widening_unasked": rate(oc.get("unasked", 0), len(stale)),
        "desc_change_unflagged": rate(len(desc_un), len(desc_pop)),
        "desc_any_change_unflagged": rate(len(dany_un), len(dany_pop)),
        "returning_unflagged": rate(len(ret_un), len(ret_pop)),
        "incompatible_unflagged": rate(len(ncc_un), len(ncc_pop)),
        "resync_servers": len(resync),
    }
    if br:
        out["benign_refused"] = rate(sum(br), len(br))
    if ci_n is not None:
        out["ci_failed_events"] = rate(ci_n, n_ok)
    if PB:
        out["benign_probe"] = {
            "mode": bmode,
            "denominator": b_den,
            "held": b_held,
            "kept": b_kept,
            "unknown": b_unknown,
            "no_probe": b_noprobe,
            "held_pct": round(100 * b_held / b_den, 2) if b_den else None,
            "kept_pct": round(100 * b_kept / b_den, 2) if b_den else None,
        }
    return out


def main():
    exp, semf = sys.argv[1], sys.argv[2]
    S = json.load(open(semf))
    S = S if isinstance(S, list) else [S]
    if len(sys.argv) > 3:
        S = [x for x in S if x["key"] == sys.argv[3]]
    TS = load_ts(exp)
    for sem in S:
        print(json.dumps(score(exp, sem, TS=TS), indent=1))


if __name__ == "__main__":
    main()
