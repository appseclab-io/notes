# Upstream: cdxgen

The report written from this lab for [cdxgen/cdxgen](https://github.com/cdxgen/cdxgen).

| File | What it is |
| --- | --- |
| `issue-rewrites.md` | A title and a body to paste. A draft, not posted |

Every count in it comes from `../../results.txt`, and the 28 files it prints are files of `../../cases/`.

## What it says

Eight uses of RSA, each written with 16 ways to reach the function and 16 ways to write the name, 2,048 files, every one run and checked before the scan. The source at `da62d8c` gets 712 right and writes no entry that says RSA for 1,236. The two ways multiply: 2,038 of the 2,048 files are what the first line and the first column of their grid say. So the report is a short list of ways that are not read, most mechanical first: compiled CommonJS (0 of 27), ways to reach the function inside one file, where the name comes from, a rewrite read in one call and not in another, and a padding under a name. It also reports one rule that lists RSA where there is none: a token name in a variable or in a comparison, in 4 of the 17 files that name RSA without using it.

## What the project already says

Three things the report leaves alone, because the project's documentation describes them: the digest passed to `crypto.sign` is a hash ([`docs/ADVANCED.md`](https://github.com/cdxgen/cdxgen/blob/da62d8ccc6765a4a9ba16ed25313689506b00397/docs/ADVANCED.md)), the analysis is "file-local plus one step across files" for keys (the same page), and a name with no OID is skipped. The report lists the names read from another file and says it does not ask for them.

The rule of its section 6, the `StringLiteral` visitor, is not in the documentation we read.

## Status

Written on 29 November 2026, not posted.

- On that day the tracker had no issue on these points, and `master` was still at `da62d8c`, with 13.9.0 the latest release. The searches are in the lab of note 017 (`../../../017-where-do-we-use-rsa/upstream/cdxgen/README.md`), which holds another report, on calls and paddings the scanner does not read, posted on 29 November 2026 as [cdxgen issue 4923](https://github.com/cdxgen/cdxgen/issues/4923).
- The text ends with a "Write-up" section and an "AI use" section, level `ai-copilot`, as issues 4896, 4917 and 4918 did. The "Write-up" section links to note 018, and the report says its files are in the lab of the note. Both were published on 30 November 2026, after the text was written.
- "What would help" ends with an offer to send the cases as test fixtures. Whether to make that offer is decided before posting.
- Outside code the text writes RSASSA-PKCS1-v1_5 and never "PKCS" followed by the number sign and 1: on GitHub that would link to issue 1 of the repository.
