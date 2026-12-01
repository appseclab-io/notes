<!--
Posted on 1 Dec 2026 (13:02:25 UTC) as https://github.com/CycloneDX/specification/discussions/1260#discussioncomment-20053764
(category Q&A, a reply in the thread of Mehrn0ush's comment). The text below the comment is the reply as posted,
compared with the page that day. It answers Mehrn0ush's reply of 1 Dec 2026 with the test promised in the thread. Every number comes from
../../results.txt (run of 1 Dec 2026, after the review described in the README). It reports measurements only: the
suggested property and its values are Mehrn0ush's, and the reply proposes no schema change of its own.
What it takes care to say: the counts follow a grid we made up; the rule "what holds without looking at
callers" is ours, applied by hand to facts recorded per file, not a tool's output; the unit and the horizon of the
measure; that whether a key kept and never reused is ephemeral is a matter of definition; and that cdxgen
documents keyScope as where a key is held, not as a lifetime. It names no pull request with owner/repo#number,
which would put a link to this comment on that pull request's page.
The lab link points to the branch pending/022-static-or-ephemeral, pushed on 1 Dec 2026, because notes main keeps
labs of published notes only. When the note is published and the lab reaches main, the posted reply has to be
edited to link main, before the branch is deleted.
-->

Thanks, @Mehrn0ush. I ran the test I offered. These are counts on a grid I made up, not rates, and the rule in the second bullet is mine, applied by hand, not a tool's output.

216 small Node.js files, each run for 8 operations (an encryption or a key agreement), counting the distinct keys used: 8 = ephemeral, 1 = static. No file decides how it is called, so each ran with its entry point called once for the 8 messages, once per message in turn, and once per message all at once, and with fresh and with repeated bytes where the key bytes come from a caller.

- **Measured:** 24 ephemeral and 144 static in every run; 48 where the caller decides (how it calls in 38, the bytes it passes in the other 10). A key made once per call of the entry point (per batch or session) is among the 48; if per-session counts as ephemeral, 20 of them are.
- **Without looking at callers**, the code that makes the key settles 148: static for 144 (a stored input, or a key made once per module load), ephemeral for 4 (a fresh key used once that never leaves its function). For the other 68, `unknown` is the honest value: those 48, and 20 decided by code elsewhere in the project.
- **Created per call, then stored or returned:** in 20 files each key served exactly one operation in every run: 8 returned or captured and used once, 12 left reachable (a module variable, a `Map`, another module) and never used again. Whether that last kind is ephemeral is a matter of definition. In 6 other files, a key kept in a module variable or another module served all 8 operations when the calls came at once. Either way the callers decided, which fits `unknown` when the analysis cannot tell.
- **Scope:** cdxgen (master, `2547b2e`) documents `keyScope` as where the key is held, not as a lifetime. It is identical for a key made per operation and its twin made per call of the entry point in 24 of 24 pairs.

Lab, raw results, limits and a TLS 1.3 check of RFC 9846 §4.3.8: https://github.com/appseclab-io/notes/tree/pending/022-static-or-ephemeral/001-099/022-static-or-ephemeral
