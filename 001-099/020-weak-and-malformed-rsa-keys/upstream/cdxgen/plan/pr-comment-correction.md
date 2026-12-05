<!--
Posted by the founder on 5 Dec 2026, at 00:45 UTC:
https://github.com/cdxgen/.github/pull/33#issuecomment-7428607176
The comment on GitHub and the body of this file are the same, character for character.
It goes with the correction pushed as 4c43e2b at 00:39 UTC and with the pull request body
edited at 00:45 UTC (pr-body.md, also the same as on GitHub). The text is ASCII only.
-->

I pushed a correction to the plan: it now starts from `test/data/cbom-rsa-grid`, which I had missed when I wrote it. That folder already has one entry per file, with what a CBOM must and must not say and, for each key, what OpenSSL, LibreSSL and pyca/cryptography read. So D1 takes its fields and keeps its manifest valid as it is, D2 is finished when it gives the same result as `cryptoCertsRsaGrid.poku.js`, and D4 compares that grid with lab 020 case by case, proposes the lab cases it does not cover, and adds the three open gaps as cases.

One of those gaps already shows in that folder: the recorded plugin report, `plugin-reports/trustinspector-fix.json`, gives `algorithm` `0` for the 16 `pss-oid` certificates, which cdxgen writes as `cdx:crypto:algorithm=0`, and the test does not check that property.

Two commitments are smaller now. D6 lists the other labs as candidates, not commitments, and D7 is a retest anyone can run with one command, which we run on request instead of on every release. D3 is wider: it now names every `cbom-*` folder, the three with a manifest first; it stays with a maintainer, or with us by pull request if you prefer. Risks also says that for D15 we offer cases as input, not ownership.
