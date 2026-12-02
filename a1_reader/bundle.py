# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.

"""Canonical file inventories and deterministic USTAR for the A1 reader."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import stat
import tarfile
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath


class BundleError(ValueError):
    """An input does not match the declared bundle contract."""


@dataclass(frozen=True)
class Member:
    path: str
    bytes: int
    sha256: str
    mode: int
    type: str = "file"

    def __post_init__(self) -> None:
        validate_name(self.path)
        if type(self.bytes) is not int or self.bytes <= 0:
            raise BundleError(f"invalid member size: {self.path}")
        if not isinstance(self.sha256, str) or not re.fullmatch(
            r"[a-f0-9]{64}", self.sha256
        ):
            raise BundleError(f"invalid member digest: {self.path}")
        if (
            self.type != "file"
            or type(self.mode) is not int
            or self.mode not in (0o644, 0o755)
        ):
            raise BundleError(f"invalid member type or mode: {self.path}")


def validate_name(name: str) -> None:
    if not isinstance(name, str) or not re.fullmatch(
        r"[a-zA-Z0-9_.-]+(?:/[a-zA-Z0-9_.-]+)*", name
    ):
        raise BundleError(f"noncanonical member path: {name!r}")
    if {".", "..", ".git", "__pycache__"}.intersection(
        name.split("/")
    ) or name.endswith(".pyc"):
        raise BundleError(f"noncanonical member path: {name!r}")


def canonical_json(value: object) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"
    ).encode()


def unique_keys(items: list[tuple[str, object]]) -> dict[str, object]:
    output = {}
    for key, value in items:
        if key in output:
            raise BundleError(f"duplicate JSON key: {key}")
        output[key] = value
    return output


def manifest_bytes(members: Iterable[Member]) -> bytes:
    return canonical_json([asdict(member) for member in members])


def read_manifest(raw: bytes) -> list[Member]:
    rows = json.loads(raw, object_pairs_hook=unique_keys)
    if not isinstance(rows, list) or not rows:
        raise BundleError("member manifest must be a nonempty list")
    try:
        members = [Member(**row) for row in rows]
    except TypeError as error:
        raise BundleError("invalid member manifest row") from error
    paths = [member.path for member in members]
    if sorted(set(paths)) != paths or len({path.lower() for path in paths}) != len(
        paths
    ):
        raise BundleError("member paths must be unique and sorted")
    if set(paths) & parent_paths(paths):
        raise BundleError("a file is also a parent directory")
    if manifest_bytes(members) != raw:
        raise BundleError("member manifest is not canonical")
    return members


def parent_paths(paths: Iterable[str]) -> set[str]:
    return {
        parent.as_posix()
        for path in paths
        for parent in PurePosixPath(path).parents
        if parent != PurePosixPath(".")
    }


def sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def describe(path: str, raw: bytes, mode: int = 0o644) -> Member:
    return Member(path, len(raw), sha256(raw), mode)


def safe_absolute(path: Path) -> Path:
    absolute = Path(os.path.abspath(path))
    for component in (*reversed(absolute.parents), absolute):
        if component.is_symlink():
            raise BundleError(f"symlink in path: {component}")
    return absolute


def regular_bytes(path: Path, size: int | None = None) -> bytes:
    path = safe_absolute(path)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise BundleError(f"not a regular, unlinked file: {path}")
    if size is not None and info.st_size != size:
        raise BundleError(f"size mismatch: {path}")
    with path.open("rb") as stream:
        raw = stream.read() if size is None else stream.read(size + 1)
    if size is not None and len(raw) != size:
        raise BundleError(f"size mismatch: {path}")
    return raw


def verified_bytes(root: Path, member: Member) -> bytes:
    path = root / member.path
    raw = regular_bytes(path, member.bytes)
    if (
        stat.S_IMODE(path.lstat().st_mode) != member.mode
        or sha256(raw) != member.sha256
    ):
        raise BundleError(f"member digest or mode mismatch: {member.path}")
    return raw


def verify_tree(
    root: Path, members: list[Member], manifest_name: str | None
) -> dict[str, tuple[bytes, int]]:
    root = safe_absolute(root)
    expected = {member.path: member for member in members}
    allowed_dirs = parent_paths(expected)
    checked = {}
    dirs = set()
    todo = [root]
    while todo:
        for path in todo.pop().iterdir():
            rel = path.relative_to(root).as_posix()
            if rel == manifest_name or (
                manifest_name is not None
                and rel == ".git"
                and path.is_dir()
                and not path.is_symlink()
            ):
                continue
            if rel in allowed_dirs and not path.is_symlink() and path.is_dir():
                todo.append(path)
                dirs.add(rel)
            elif rel in expected:
                member = expected[rel]
                checked[rel] = (verified_bytes(root, member), member.mode)
            else:
                raise BundleError(f"unexpected source path: {rel}")
    if checked.keys() != expected.keys() or dirs != allowed_dirs:
        raise BundleError(
            f"missing source members: {sorted(expected.keys() - checked.keys())}"
        )
    return checked


def tar_bytes(files: dict[str, tuple[bytes, int]]) -> bytes:
    if not files:
        raise BundleError("cannot archive an empty file set")
    dest = io.BytesIO()
    with tarfile.open(fileobj=dest, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, (content, mode) in sorted(files.items()):
            member = describe(name, content, mode)
            info = tarfile.TarInfo(member.path)
            info.size = member.bytes
            info.mode = member.mode
            archive.addfile(info, io.BytesIO(content))
    return dest.getvalue()


def verified_tar(raw: bytes, members: list[Member]) -> dict[str, tuple[bytes, int]]:
    pending = {member.path: member for member in members}
    files = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        for info in archive:
            validate_name(info.name)
            member = pending.pop(info.name, None)
            if member is None or info.type != tarfile.REGTYPE:
                raise BundleError(
                    f"unexpected, duplicate, or nonregular tar member: {info.name}"
                )
            if info.size != member.bytes or info.mode != member.mode or info.linkname:
                raise BundleError(f"wrong size, type, or mode: {info.name}")
            stream = archive.extractfile(info)
            if stream is None:
                raise BundleError(f"unreadable tar member: {info.name}")
            with stream:
                content = stream.read(member.bytes + 1)
            if describe(info.name, content, info.mode) != member:
                raise BundleError(f"member digest mismatch: {info.name}")
            files[info.name] = (content, info.mode)
    if pending or tar_bytes(files) != raw:
        raise BundleError("tar inventory or byte representation is not canonical")
    return files


def write_new(path: Path, raw: bytes, mode: int = 0o644) -> None:
    with safe_absolute(path).open("xb") as stream:
        stream.write(raw)
        os.fchmod(stream.fileno(), mode)


def hydrate(destination: Path, files: dict[str, tuple[bytes, int]]) -> None:
    destination = safe_absolute(destination)
    destination.mkdir(mode=0o700)
    for name, (content, mode) in sorted(files.items()):
        validate_name(name)
        path = destination / name
        path.parent.mkdir(parents=True, exist_ok=True)
        write_new(path, content, mode)
