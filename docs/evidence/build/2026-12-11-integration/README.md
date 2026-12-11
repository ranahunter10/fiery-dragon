# The 15 open PRs merged in one integration branch (2026-12-11)

**Where:** a cloud dev container: kernel 6.18 (not the target), Python 3.13.18 with `python/requirements.txt` installed by hash, gcc 13.3.0, clang 18.1.3. Nothing here ran on the VM or on a 7.0 kernel. These checks build everything and run the user-space tests. They load no BPF program and prove no kernel-side behaviour. CI's 7.0 runner and the VM matrix are still owed on this head.

**Why one branch:** the PRs were two stacks on #90, built side by side, plus #107 on `main`. Each passed CI on its own base. They had never been merged together, and they conflict in code (`daemon/records.c`, two end-to-end and mutation test files, the schema's generated files), not only in `docs/STATE.md` and the journal. Merged one by one, each PR would need a rebase and a new CI run after the one below it. Here the conflicts are resolved once and CI runs once on the combination. The maintainer chose this on 2026-12-11.

**Files:**
- [`prs.txt`](prs.txt): the 15 open PRs, each with its branch, head and base, read from GitHub's `refs/pull/N/head` and `refs/pull/N/merge`.
- [`merges.txt`](merges.txt): the merge order (first parent), and every conflict with how it was resolved.
- [`ci-lint-checks.txt`](ci-lint-checks.txt): CI's first job, step by step: ruff, the schema check, the exit-call check, the code map, the journals, the evidence checksums.
- [`make-check.txt`](make-check.txt): `make check`, which builds libbpf, bpftool, the BPF objects, the skeletons, `p15d` and the tools, then runs the layout check, the C unit tests, the exit and hardening checks, the Python reader against the C writer, every Python test file, and the evidence checksums.
- [`c-variants.txt`](c-variants.txt): CI's other C runs: the clang build with `-Werror` and its C tests, the C tests under ASan and UBSan, the queue under TSan.
- [`mutate-records.txt`](mutate-records.txt): `daemon/tests/mutate_records.py`, the record checks' planted-bug sweep, on the merged code. (`mutate_p15d.py`'s sweep needs BPF loads, so it is owed with the VM run; its 132 anchors were checked to occur exactly once each in the merged files.)

## Results

| Claim | Grade | Where |
|---|---|---|
| All 15 PR heads merge into `main` in stack order. The only conflicts are in `docs/STATE.md`, the engineering log, `daemon/records.c`, `daemon/tests/it_p15d.sh`, `daemon/tests/mutate_p15d.py`, `daemon/tests/mutate_records.py`, `docs/decisions/README.md` and the generated schema files | MEAS | `merges.txt` |
| The two stacks add record versions side by side: FILE v2 (#99, ADR-0032) and FILE_STATS v3 (#100). Both are kept. The schema regenerates from the merged `records.toml` with 36 records and 0 problems | MEAS | `merges.txt`, `ci-lint-checks.txt` |
| Engineering-log ids do not collide across the PRs. One row (E-0255) came in twice, byte-identical, and is kept once | MEAS | `merges.txt`, `ci-lint-checks.txt` |
| CI's first job passes: ruff, schema, exit calls, code map (220 files), journals (0 problems), evidence (96 checksum files, 0 failed) | MEAS | `ci-lint-checks.txt` |
| `make check` passes: 32 test files, 0 failed; hardening present in `p15-spine` and `p15d`; 96 checksum files, 0 failed | MEAS | `make-check.txt` |
| The clang `-Werror` build and C tests, the ASan/UBSan C tests and the TSan queue test pass | MEAS | `c-variants.txt` |
| The record checks' mutation sweep kills 127 of 127 planted bugs on the merged code; every anchor of both sweeps (127 and 132) occurs exactly once | MEAS | `mutate-records.txt` |
| Not run here: the BPF smoke loads, `it-p15d` end to end, the recursion and network probes, the flow-cost harness (CI's 7.0 runner); `mutate_p15d.py`'s sweep and the VM matrix | OPEN | — |

## How `docs/STATE.md` was rebuilt

Every PR edits `docs/STATE.md`, and no single copy holds everything: #107's copy (2026-11-19) is the newest, but lacks decisions taken 47 and 48, which the copies on #90's descendants have. The file was rebuilt section by section from all 15 copies:
- the header, *Resuming a session* and *Phase 0 gate*: #107's copy;
- *Next step*: items 0 to 21 are the same in every copy that has them; item 22 has three versions, and the graph stack's (#91 to #108) contains every sentence of the others except one of `main`'s that it replaces;
- *Decisions taken* (1 to 48) and *Decisions waiting* (1 to 145): the union of all copies. Each number has exactly one wording across the copies that hold it.
- then a new first entry in *Next step*, item 0, for this merge.
