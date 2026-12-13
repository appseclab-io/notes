<!-- Posted 12/12/2026 at 14:23 UTC as https://github.com/cdxgen/cdxgen/issues/5044#issuecomment-7653212954, answering the maintainer (prabhu, 11/12/2026, 19:03 UTC). The "after" line rests on two runs of 12/12/2026, at 03:01 and 03:02 UTC (network off, the programs of cases/python), with 5b46a1830's node_modules. The first ran on the tree committed as da39b8606. The second ran on the same tree without the alias line in data/pypi-pkg-aliases.json. The "before" line is the lab's grid on cdb9f7a (cbom -t python), not a run of 5b46a1830. lib/cli/managedBom.js, which the branch also changes, changed between the two. Copied from GitHub on 12/12/2026, 15:05 UTC. -->

Took your suggestion and implemented it: https://github.com/arrudacelso/cdxgen/tree/fix/pypi-module-record-mapping (commit da39b8606, on master 5b46a1830).

What "map through RECORD" means here: `import oqs` names a module, not a distribution. Before falling back to `pypi-pkg-aliases.json` or the module's own name, `getPyModules` now asks the installed distributions which one provides it. It looks in the venv cdxgen creates for the scan, `VIRTUAL_ENV`, and a `.venv`/`venv` in the project. For each `*.dist-info` it reads `top_level.txt`, or, when the wheel has none (liboqs-python), the top-level paths in `RECORD`. The name comes from `METADATA`. A module that two installed distributions provide keeps the old path. The resolved name also goes back on the modules list, so the declared package picks up the imported symbols and becomes `required`.

Retest on the same 74 programs (`-t python --include-crypto --evidence --deep`, network off):

- before: `pkg:pypi/liboqs-python@0.16.0.2` (optional) + `pkg:pypi/oqs@latest` (required)
- after: only `pkg:pypi/liboqs-python@0.16.0.2` (required), with or without the new `"oqs": "liboqs-python"` alias, which the branch also adds for scans with no environment.

Test in `pythonutils.poku.js`. Written with Claude Code and reviewed by me. Since I can't open PRs here, the branch is up for review.
