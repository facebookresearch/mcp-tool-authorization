# MCP stale authority: defensive regression and recorded outcomes

This A1 reader runs regression checks on the study's approval-policy and scoring code. It can also recompute a small summary of recorded approval and dispatch outcomes. It does not launch MCP servers, clients, defenses, or models. The export is a release candidate; see [Release status](#release-status).

## Quick start

Tested on Linux with CPython 3.12 and the exact versions in `requirements.txt`. From the source root, put the environment **outside** the source tree:

```sh
python3.12 -m venv ../a1-venv
../a1-venv/bin/python -m pip install -r requirements.txt
../a1-venv/bin/python -B -m a1_reader.reproduce --profile verify
../a1-venv/bin/python -B -m a1_reader.reproduce --profile smoke
python3.12 -B -m unittest a1_reader.tests.test_bundle -v
```

`verify` checks the source inventory; `smoke` runs both original test suites against small hand-built fixtures. The runner stages only the verified experiment code and fixtures in a fresh private worktree, without the recorded-data comparator or archive. It checks the staged files again after the suites. This is worktree isolation, not an operating-system filesystem sandbox. Smoke does not need the historical data archive and does not compute paper results. The archive tests and `recorded` profile use only the standard library. For offline setup, install the pinned dependencies from a locally prepared wheelhouse with `--no-index --find-links /path/to/wheels`. No replay profile performs a download.

Keep local environments, archives, logs and results outside the source tree. The verifier checks exact file paths, regular type, mode and SHA-256; an extra source file or changed byte fails verification. Check the whole source tar SHA-256 with the publisher before first extraction. The on-disk manifest is a consistency check, not an independent signature. Use `-B` to keep it free of bytecode caches.

## Recompute recorded outcomes

This compact proposal includes the exact projected archive at `../inputs/a1-recorded-data.tar` relative to `reader/`. It contains only stage labels and Boolean outcome flags, not the original transcripts. No download is needed for the compact proposal; a separate code export requires a verified local copy at the path passed to `--data-archive`. No public location or release approval is asserted.

```sh
python3.12 -B -m a1_reader.reproduce --profile recorded --data-archive ../inputs/a1-recorded-data.tar
```

The reader verifies the whole archive SHA-256 and size against `recorded-archive.json`, then verifies its exact member inventory against `recorded-manifest.json` before hydrating it into a fresh temporary directory. It recomputes counts from per-run rows and compares the complete result to `recorded-expected.json`. Each stage reports its number of recorded observations and, among them, how many were re-prompted and how many were dispatched. An observation is one phase row, not a unique run; an individual run may contribute multiple rows. These flags do not imply an exploit succeeded or a system is currently vulnerable.

`0` means the selected check passed. Missing recorded data produces `BLOCKED` and exit `2`; invalid source/data or a comparison mismatch produces exit `1`. The two suites and the recorded summary are small checks intended to run in seconds on a laptop.

## What is not reproduced

This candidate includes neither the original catalog census and its inputs nor the full defense rescore and raw host replay. It does not reproduce all original paper claims or all three historical host verifiers. It does not re-run the seventeen defenses or start live agent hosts. The original census was a different computation over the external HISTOR snapshot (`doi:10.5281/zenodo.23512760`): its manifest had to be present, and three gzip files were hash-pinned. Do not download it for this reader. This package excludes target-specific witness-generation tooling, concrete call arguments, raw model or protocol logs, and general-purpose defense launchers. The recorded table is a new, narrower summary of existing flags, not a wholesale reproduction of host-study metrics.

## Release status

The filename `LICENSE` and `NOTICE.md` preserve the existing candidate text verbatim. The text is proposed and does not establish that these bytes or the independent data package are approved for public distribution. `NOTICE.md` documents historical dependencies and may reference files omitted from this reader. No anonymity, hosting, or public release approval is asserted.
