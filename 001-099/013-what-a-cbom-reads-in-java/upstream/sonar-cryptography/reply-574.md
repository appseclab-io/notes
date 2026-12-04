# Reply on issue 574 (POSTED by the founder on 4 Dec 2026 at 22:58:52 UTC: https://github.com/cbomkit/sonar-cryptography/issues/574#issuecomment-7426559093 ; body read back through the API, identical to the text below)

The comment answers Marouane Achbari (ma7bor), who wrote on 4 December 2026 at 21:11 UTC: https://github.com/cbomkit/sonar-cryptography/issues/574#issuecomment-7424353622

He asked whether the founder would fix the issue himself, and offered to take C01 and C02.

**The founder's decision (4 Dec 2026):** C01 and C02 go to him. The text also says that no PR is in the works for C04 and C05. If the founder wants to keep those two, the second sentence changes.

**Sources for each statement:**
- The comment and the issue body: GitHub API, read on 4 Dec 2026.
- The files named: this folder, on public main.
- The 1088-byte ciphertext of C01: `results-run.txt`.
- `JcaKemMapper` and 768: S04 and "Where it seems to come from" in issue 572 (`issue-1-sizes.md`).
- That `KEM.getInstance("ML-KEM")` takes its parameter set from the key: a 24-combination test on Temurin 27+35, run during the review on 4 Dec, with 0 deviations. The family name accepted all three sizes and gave the right ciphertext size for each. `getAlgorithm()` stays "ML-KEM".
- The closing sentence: the disclosure wording the founder chose for projects started at IBM.

**Independent review (subagent, 4 Dec), applied.** Verdict: post with edits. Every claim checked out.
- `JcaKemMapper` is identical on main (b3e769f, 4 Dec) and on 1.7.0. Main still has no KEM or KDF rule.
- Edits applied:
  - the probe now has its own link;
  - "from my side";
  - "plugin 1.7.0";
  - the scan is offered "once your PR is up", with the results posted on the PR;
  - a line that no case covers ML-KEM-1024.
- **If the scan happens:** run it in a throwaway SonarQube (a container), because a plugin runs arbitrary Java on the server that loads it.
- Left out of the comment: probe case P03 calls `KEM.getInstance("DHKEM")`, which `JcaKemMapper` does not map, and it is outside his scope.

---

Hi @ma7bor, thanks for offering. I'm not planning a PR for any part of this, so from my side, please go ahead with C01 and C02. C04 and C05 are free as well, for you or anyone. The `SecureRandom` point is a question for the maintainers.

In case it saves you time, the reproducer behind this issue is public: https://github.com/appseclab-io/notes/tree/main/001-099/013-what-a-cbom-reads-in-java/upstream/sonar-cryptography
- `jdk/` has `Coverage.java` (C01 to C05) and `Inputs.java`, which makes the ML-KEM-768 key pair that C01 receives.
- `results-run.txt` is what each case did on JDK 27.
- `results-sonar.txt` is what plugin 1.7.0 listed, case by case.

Once your PR is up, if it helps, I can scan this reproducer and the 55-case probe of note 013 (https://github.com/appseclab-io/notes/tree/main/001-099/013-what-a-cbom-reads-in-java/probe) with a build of it. I would then post on the PR which cases gain an entry.

One overlap with #572: if the new rule goes through `JcaKemMapper`, that mapper turns the name `"ML-KEM"` into ML-KEM-768 (S04 there). In C01 that happens to be right, since the key is ML-KEM-768 (a 1088-byte ciphertext). But `KEM.getInstance("ML-KEM")` takes its parameter set from the key, so an ML-KEM-1024 key would get the same entry. No case in the reproducer covers that.

For transparency: I currently work at IBM. All of this research is my own: it is not IBM's work, and here I speak for myself.
