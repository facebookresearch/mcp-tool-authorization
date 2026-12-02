# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.

"""Run the A1 defensive regression or aggregate projected recorded observations."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

from .bundle import (
    BundleError,
    canonical_json,
    describe,
    hydrate,
    read_manifest,
    regular_bytes,
    sha256,
    unique_keys,
    verified_tar,
    verify_tree,
)
from .observations import read_runs, summarize

SOURCE_MANIFEST: str = "SOURCE_MANIFEST.json"
SMOKE_TESTS: tuple[str, ...] = (
    "experiments/tests/test_policy_conformance.py",
    "experiments/tests/test_scorer_semantics.py",
)
SMOKE_MEMBERS: frozenset[str] = frozenset(
    (
        *SMOKE_TESTS,
        "experiments/policy.py",
        "experiments/conformance.py",
        "experiments/defense_replay/score_v4.py",
        "experiments/tests/data/allfail_regressions.json",
        "experiments/tests/data/defrep_conf/events.jsonl",
        "experiments/tests/data/defrep_conf/labels.jsonl",
        "experiments/tests/data/defrep_conf/toolsets.jsonl.gz",
    )
)


def verify_source(root: Path) -> dict[str, tuple[bytes, int]]:
    manifest = root / SOURCE_MANIFEST
    if manifest.lstat().st_mode & 0o7777 != 0o644:
        raise BundleError("source manifest mode mismatch")
    size = manifest.lstat().st_size
    if not 0 < size <= 256 * 1024:
        raise BundleError("source manifest is empty or oversized")
    members = read_manifest(regular_bytes(manifest, size))
    return verify_tree(root, members, SOURCE_MANIFEST)


def archive_files(root: Path, archive: Path) -> dict[str, tuple[bytes, int]]:
    pin = json.loads(
        regular_bytes(root / "recorded-archive.json"), object_pairs_hook=unique_keys
    )
    if (
        set(pin) != {"bytes", "sha256"}
        or type(pin["bytes"]) is not int
        or not 0 < pin["bytes"] <= 4 * 1024 * 1024
    ):
        raise BundleError("invalid recorded archive pin")
    raw = regular_bytes(archive, pin["bytes"])
    if sha256(raw) != pin["sha256"]:
        raise BundleError("recorded archive SHA-256 mismatch")
    members = read_manifest(regular_bytes(root / "recorded-manifest.json"))
    if [member.path for member in members] != ["observations.json"]:
        raise BundleError("unexpected recorded manifest inventory")
    return verified_tar(raw, members)


def recorded(root: Path, archive: Path) -> dict[str, object]:
    files = archive_files(root, archive)
    with tempfile.TemporaryDirectory(prefix="a1-projected-") as scratch:
        destination = Path(scratch) / "observations"
        hydrate(destination, files)
        produced = summarize(
            read_runs(regular_bytes(destination / "observations.json"))
        )
    if canonical_json(produced) != regular_bytes(root / "recorded-expected.json"):
        raise BundleError("recorded phase totals differ from the pinned comparator")
    return produced


def run_smoke_suite(script: str, producer: Path, scratch: Path) -> int:
    result = subprocess.run(
        [sys.executable, "-I", "-B", script],
        cwd=producer,
        check=False,
        timeout=60,
        capture_output=True,
        text=True,
        env={"TMPDIR": str(scratch), "PYTHONNOUSERSITE": "1"},
    )
    if result.returncode != 0:
        details = result.stderr.strip() or result.stdout.strip()
        raise BundleError(f"{script} exited {result.returncode}: {details}")
    # A successful process without the suite's check summary is not a pass.
    lines = result.stdout.splitlines()
    checked = (
        re.fullmatch(r"([1-9][0-9]*) checks, 0 failed", lines[-1]) if lines else None
    )
    if checked is None:
        raise BundleError(f"{script} did not report a nonempty passing suite")
    print(f"{script}: {checked[0]}", file=sys.stderr)
    return int(checked[1])


def smoke(verified: dict[str, tuple[bytes, int]]) -> dict[str, object]:
    actual = {path for path in verified if path.startswith("experiments/")}
    if actual != SMOKE_MEMBERS:
        raise BundleError(
            "smoke source and fixture inventory does not match its closure"
        )
    files = {path: verified[path] for path in sorted(SMOKE_MEMBERS)}
    members = [describe(path, *file) for path, file in files.items()]
    with tempfile.TemporaryDirectory(prefix="a1-smoke-") as private:
        producer = Path(private) / "producer"
        scratch = Path(private) / "scratch"
        scratch.mkdir(mode=0o700)
        hydrate(producer, files)
        checks = {
            script: run_smoke_suite(script, producer, scratch) for script in SMOKE_TESTS
        }
        verify_tree(producer, members, manifest_name=None)
    return {"suites_run": len(checks), "checks_by_suite": checks}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--profile", choices=("verify", "smoke", "recorded"), default="smoke"
    )
    parser.add_argument("--data-archive", type=Path)
    args = parser.parse_args()
    if args.profile == "recorded" and args.data_archive is None:
        print(
            "BLOCKED: provide --data-archive /path/to/a1-recorded-data.tar",
            file=sys.stderr,
        )
        return 2
    root = Path(__file__).absolute().parents[1]
    if Path.cwd() != root:
        parser.error("run from the extracted GitHub source root")
    try:
        verified = verify_source(root)
        result = {}
        if args.profile == "smoke":
            result = smoke(verified)
        if args.profile == "recorded":
            archive = args.data_archive
            if archive is None:
                raise BundleError("recorded archive is required")
            if not archive.exists():
                print(
                    f"BLOCKED: recorded archive not found: {archive}", file=sys.stderr
                )
                return 2
            result = recorded(root, archive)
    except (OSError, ValueError, tarfile.TarError, subprocess.SubprocessError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    sys.stdout.buffer.write(
        canonical_json(
            {
                "verdict": "PASS",
                "profile": args.profile,
                "source_members_checked": len(verified),
                **result,
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
