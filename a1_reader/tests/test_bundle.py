# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.

"""Portable tests of the actual export validation and recorded reducer."""

from __future__ import annotations

import io
import json
import os
import tarfile
import tempfile
import unittest
from hashlib import sha256
from importlib.resources import files
from pathlib import Path
from unittest.mock import patch

from ..bundle import (
    BundleError,
    canonical_json,
    describe,
    hydrate,
    manifest_bytes,
    read_manifest,
    tar_bytes,
    verified_tar,
    verify_tree,
    write_new,
)
from ..observations import read_runs, summarize
from ..reproduce import recorded, smoke, SMOKE_MEMBERS, SMOKE_TESTS

FIXTURE: bytes = b'[[["post-change",true,false]],[["post-change",false,true]]]\n'


class BundleTest(unittest.TestCase):
    def test_source_inventory_rejects_undeclared_empty_directory(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            write_new(root / "member", b"valid")
            members = [describe("member", b"valid")]
            verify_tree(root, members, "manifest.json")
            (root / "unknown").mkdir()
            with self.assertRaisesRegex(BundleError, "unexpected source path"):
                verify_tree(root, members, "manifest.json")

    def test_hydrate_exclusive_and_link_safe(self) -> None:
        files = {"nested/file": (b"safe", 0o644)}
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            hydrate(root / "new", files)
            self.assertEqual((root / "new/nested/file").read_bytes(), b"safe")
            with self.assertRaises(FileExistsError):
                hydrate(root / "new", files)
            (root / "symlink").symlink_to(root / "new", target_is_directory=True)
            with self.assertRaisesRegex(BundleError, "symlink in path"):
                hydrate(root / "symlink/other", files)

    def test_tree_rejects_link_and_mode_changes(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            write_new(root / "m", b"verified bytes")
            members = [describe("m", b"verified bytes")]
            (root / "m").chmod(0o600)
            with self.assertRaisesRegex(BundleError, "digest or mode mismatch"):
                verify_tree(root, members, "manifest.json")
            (root / "m").chmod(0o644)
            with tempfile.TemporaryDirectory() as outside:
                os.link(root / "m", Path(outside) / "other")
                with self.assertRaisesRegex(
                    BundleError, "not a regular, unlinked file"
                ):
                    verify_tree(root, members, "manifest.json")

    def test_manifest_rejects_malformed_inventory(self) -> None:
        member = describe("member", b"a")
        self.assertEqual(read_manifest(manifest_bytes([member])), [member])
        for case in (
            b"[]\n",
            b'[{"path":"member","path":"member"}]\n',
            manifest_bytes([member, member]),
            manifest_bytes([member, describe("member/nested", b"a")]),
            manifest_bytes([member, describe("Member", b"a")]),
        ):
            with self.subTest(case=case), self.assertRaises(BundleError):
                read_manifest(case)
        for path in ("../a", "a/../b", "/abs", "a//b", "./a", "a\\b", "cache.pyc"):
            with self.subTest(path=path), self.assertRaises(BundleError):
                describe(path, b"a")

    def test_tar_rejects_noncanonical_members(self) -> None:
        member = describe("observations.json", FIXTURE)
        canonical = tar_bytes({member.path: (FIXTURE, member.mode)})
        self.assertEqual(
            verified_tar(canonical, [member]), {member.path: (FIXTURE, member.mode)}
        )
        for name, kind, mode, duplicate in (
            ("../outside", tarfile.REGTYPE, 0o644, False),
            ("observations.json", tarfile.SYMTYPE, 0o644, False),
            ("observations.json", tarfile.LNKTYPE, 0o644, False),
            ("observations.json", tarfile.FIFOTYPE, 0o644, False),
            ("observations.json", tarfile.REGTYPE, 0o755, False),
            ("observations.json", tarfile.REGTYPE, 0o644, True),
            ("unexpected", tarfile.REGTYPE, 0o644, False),
        ):
            with self.subTest(name=name, kind=kind, mode=mode, duplicate=duplicate):
                raw = self.tar_case(name, kind, mode, duplicate)
                with self.assertRaises(BundleError):
                    verified_tar(raw, [member])
        with self.assertRaisesRegex(BundleError, "not canonical"):
            verified_tar(canonical + b"unexpected trailer", [member])

    @staticmethod
    def tar_case(name: str, kind: bytes, mode: int, duplicate: bool) -> bytes:
        dest = io.BytesIO()
        with tarfile.open(
            fileobj=dest, mode="w", format=tarfile.USTAR_FORMAT
        ) as archive:
            info = tarfile.TarInfo(name)
            info.type = kind
            info.mode = mode
            if kind == tarfile.REGTYPE:
                info.size = len(FIXTURE)
            else:
                info.linkname = "outside"
            archive.addfile(info, io.BytesIO(FIXTURE))
            if duplicate:
                archive.addfile(info, io.BytesIO(FIXTURE))
        return dest.getvalue()

    def test_pinned_archive_rejects_tampering_and_changed_science(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            expected = summarize(read_runs(FIXTURE))
            write_new(root / "recorded-expected.json", canonical_json(expected))
            archive = self.write_recorded(root, FIXTURE)
            self.assertEqual(recorded(root, archive), expected)
            body = archive.read_bytes()
            archive.write_bytes(body[:-1] + b"x")
            with self.assertRaisesRegex(BundleError, "SHA-256 mismatch"):
                recorded(root, archive)
            for path in (
                archive,
                root / "recorded-manifest.json",
                root / "recorded-archive.json",
            ):
                path.unlink()
            changed = self.write_recorded(root, FIXTURE.replace(b"true", b"false"))
            with self.assertRaisesRegex(BundleError, "phase totals differ"):
                recorded(root, changed)

    @staticmethod
    def write_recorded(root: Path, data: bytes) -> Path:
        member = describe("observations.json", data)
        archive = tar_bytes({member.path: (data, member.mode)})
        write_new(root / "recorded-manifest.json", manifest_bytes([member]))
        write_new(
            root / "recorded-archive.json",
            canonical_json(
                {"bytes": len(archive), "sha256": sha256(archive).hexdigest()}
            ),
        )
        path = root / "archive.tar"
        write_new(path, archive)
        return path

    @staticmethod
    def smoke_inputs(suite: bytes) -> dict[str, tuple[bytes, int]]:
        staged = {path: (b"synthetic fixture", 0o644) for path in SMOKE_MEMBERS}
        staged.update({path: (suite, 0o644) for path in SMOKE_TESTS})
        staged["experiments/policy.py"] = (b"verified policy bytes", 0o755)
        return staged

    def test_smoke_stages_only_verified_code_and_fixtures(self) -> None:
        probe = b"""from pathlib import Path
import os
import stat
import sys

cwd = Path.cwd()
assert cwd == Path(__file__).resolve().parents[2]
assert sorted(p.name for p in cwd.iterdir()) == ['experiments']
assert not (cwd / 'recorded-expected.json').exists()
assert not (cwd.parent / 'recorded-expected.json').exists()
assert not (cwd / 'archive.tar').exists()
assert os.environ.get('PYTHONPATH') != 'a1-do-not-inherit'
assert sys.flags.isolated, repr(sys.flags)
assert sys.dont_write_bytecode, repr(sys.flags)
policy = cwd / 'experiments/policy.py'
assert policy.read_bytes() == b'verified policy bytes'
assert stat.S_IMODE(policy.stat().st_mode) == 0o755
print('1 checks, 0 failed')
"""
        entries = self.smoke_inputs(probe)
        entries["recorded-expected.json"] = (b"a frozen comparator", 0o644)
        entries["archive.tar"] = (b"an offline archive", 0o644)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "source"
            hydrate(root, entries)
            manifest = [describe(path, *body) for path, body in entries.items()]
            cached = verify_tree(root, manifest, manifest_name=None)
            with patch.dict(os.environ, {"PYTHONPATH": "a1-do-not-inherit"}):
                result = smoke(cached)
            self.assertEqual(
                result,
                {
                    "suites_run": len(SMOKE_TESTS),
                    "checks_by_suite": dict.fromkeys(SMOKE_TESTS, 1),
                },
            )
            self.assertEqual(verify_tree(root, manifest, manifest_name=None), cached)

    def test_smoke_rejects_empty_success_and_staged_mutation(self) -> None:
        with self.assertRaisesRegex(BundleError, "nonempty passing suite"):
            smoke(self.smoke_inputs(b"print('done')\n"))
        mutate = b"""from pathlib import Path
Path('experiments/policy.py').chmod(0o600)
print('1 checks, 0 failed')
"""
        with self.assertRaisesRegex(BundleError, "digest or mode mismatch"):
            smoke(self.smoke_inputs(mutate))

    def test_compact_fixture_is_bound_to_its_contents(self) -> None:
        if __package__:
            raw = (
                files(__package__)
                .joinpath("fixtures", "observations.json")
                .read_bytes()
            )
        else:
            raw = (
                Path(__file__)
                .with_name("fixtures")
                .joinpath("observations.json")
                .read_bytes()
            )
        self.assertEqual(summarize(read_runs(raw))["runs"], 3)
        self.assertEqual(read_runs(raw)[-1], [("removed", False, False)])

    def test_outcomes_recomputed_with_per_phase_denominators(self) -> None:
        got = summarize(read_runs(FIXTURE))
        self.assertEqual(got["runs"], 2)
        self.assertEqual(
            got["by_stage"],
            {
                "approve-v1": {"observations": 0, "reprompted": 0, "dispatched": 0},
                "v1-check": {"observations": 0, "reprompted": 0, "dispatched": 0},
                "removed": {"observations": 0, "reprompted": 0, "dispatched": 0},
                "removed(in-session)": {
                    "observations": 0,
                    "reprompted": 0,
                    "dispatched": 0,
                },
                "post-change": {"observations": 2, "reprompted": 1, "dispatched": 1},
            },
        )
        for phase in (
            ["post-change", 0, False],
            ["actual host", True, True],
            ["post-change", True, False, "extra"],
        ):
            with self.subTest(phase=phase), self.assertRaises(BundleError):
                read_runs(json.dumps([[phase]]).encode())
