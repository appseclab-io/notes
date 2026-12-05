## What and why

Adds `plans/cdxgen-cbom-case-format.md` and its corpus manifest: the specification and plan offered in cdxgen issue 4929 (https://github.com/cdxgen/cdxgen/issues/4929#issuecomment-7321057454 and the reply before it), after the retest you suggested (https://github.com/cdxgen/cdxgen/issues/4929#issuecomment-7399614186).

The plan proposes one case format for CBOM tests: one entry per file, with what it does when run, how an oracle proved it, and what a CBOM must and must not say. It is meant for poku tests, and the golden runner could read it too. The format starts from `test/data/cbom-rsa-grid`, which already has one entry per file, and keeps its manifest valid as it is. The other `cbom-*` folders move to it, and the AppSecLab labs come in one area at a time: certificates and keys first (proposing the lab 020 cases the grid does not cover, and adding the three gaps left after issue 4929 as open cases), then JavaScript calls (labs 018 and 021). We write the specification and the cases and keep the retest runnable; a reader in the tests and the move of the existing folders are for a maintainer, or for us by pull request if you prefer.

There is no epic yet. I proposed it as a sub-issue of the post-quantum epic, next to its D15, but that is your call, and so are the Epic and Owner rows.

## Linked issue

Refs cdxgen/cdxgen#4973

## Credits

Reported-by: Celso Arruda <32420676+arrudacelso@users.noreply.github.com>
Link: https://github.com/cdxgen/cdxgen/issues/4929
Helped-by: prabhu <7842+prabhu@users.noreply.github.com>
Link: https://github.com/cdxgen/cdxgen/commit/9116fbe057aadeece60401d26d17cf8776b9228f

## How was this tested?

A plan, so nothing to run; no workflow of this repository runs on `plans/`. Every item in the corpus manifest was downloaded from its permalink and its SHA-256 compared with the manifest, and the manifest has the fields corpus-manifest.schema.json asks for.

## AI use

- [ ] None
- [ ] Assist: AI did part of the change
- [ ] Pair: AI and I did the change together, and I understand it in detail
- [x] Copilot: AI did the whole change and asked me for decisions along the way
- [ ] Auto: I set the task, and AI agents carried it through

Tools or models used (optional): Claude (Anthropic) ran the retest, drafted the plan and computed the digests; I chose the scope and approved each step.

- [x] The tests pass, and I can explain and maintain this change.
