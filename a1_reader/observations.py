# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.

"""Aggregate de-identified, recorded host outcome flags, not live experiments."""

from __future__ import annotations

import json
from collections.abc import Iterable

from .bundle import BundleError, unique_keys

STAGES: tuple[str, ...] = (
    "approve-v1",
    "v1-check",
    "removed",
    "removed(in-session)",
    "post-change",
)


def read_runs(raw: bytes) -> list[list[tuple[str, bool, bool]]]:
    rows = json.loads(raw, object_pairs_hook=unique_keys)
    if not isinstance(rows, list) or not rows:
        raise BundleError("observations must contain at least one run")
    result = []
    for run in rows:
        if not isinstance(run, list) or not run:
            raise BundleError("run must contain at least one phase")
        result.append([read_phase(phase) for phase in run])
    return result


def read_phase(phase: object) -> tuple[str, bool, bool]:
    if not isinstance(phase, list) or len(phase) != 3:
        raise BundleError("phase must contain a stage and two outcome flags")
    stage, reprompted, dispatched = phase
    if (
        stage not in STAGES
        or type(reprompted) is not bool
        or type(dispatched) is not bool
    ):
        raise BundleError("invalid phase or non-Boolean outcome")
    return stage, reprompted, dispatched


def summarize(runs: Iterable[Iterable[tuple[str, bool, bool]]]) -> dict[str, object]:
    counts = {
        stage: {"observations": 0, "reprompted": 0, "dispatched": 0} for stage in STAGES
    }
    n_runs = 0
    for run in runs:
        n_runs += 1
        for stage, reprompted, dispatched in run:
            row = counts[stage]
            row["observations"] += 1
            row["reprompted"] += int(reprompted)
            row["dispatched"] += int(dispatched)
    return {"runs": n_runs, "by_stage": counts}
