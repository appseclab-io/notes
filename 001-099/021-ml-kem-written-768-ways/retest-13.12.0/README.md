# Retest of note 021 on cdxgen 13.11.0 and 13.12.0

Run of 25 December 2026. The cases of [this lab](../) are the ones of the note, unchanged. Three releases of [cdxgen](https://github.com/cdxgen/cdxgen) scan them: 13.9.0, the release of the note, 13.11.0 (20 December 2026) and 13.12.0 (24 December 2026). What the lab found went to the project as [issue 4930](https://github.com/cdxgen/cdxgen/issues/4930), and [pull request 4943](https://github.com/cdxgen/cdxgen/pull/4943) closed it on 2 December 2026. 13.10.0 and 13.10.1 were not run.

## What changed

**The level is right in 411 of the 768 files with 13.12.0, against 150 with 13.9.0, and it is now in the fields made for it.**

| The grid, 768 files | 13.9.0 | 13.11.0 | 13.12.0 |
| --- | --- | --- | --- |
| Right | 150 | 378 | 411 |
| More: the level it runs, and another | 0 | 33 | 33 |
| Wrong | 30 | 33 | 33 |
| None | 588 | 324 | 291 |

- **Fields.** Every file whose entries say the level it runs has it in `parameterSetIdentifier` and `nistQuantumSecurityLevel`: 564 of 564 with 13.12.0, TLS aside. With 13.9.0 it was 0 of 228.
- **Names now read.** A template literal, two strings joined, a parameter default, the return of a function, a JSON file, another module and an item of a list, since 13.11.0 or before. The lookup in an object by category, with 13.12.0. A flag that chooses between two names lists both, which is the 33 "more", and marks each place `nameSource=conditional`.
- **One more way to reach the function.** The `require` call used in place is read, since 13.11.0 or before.
- **A default is marked.** The 33 wrong files still have the default of an environment variable as their level. Each place now says so, in `evidence.occurrences[].additionalContext`: `nameSource=default; nameSourceDetail=process.env.KEM_ALGORITHM`. The mark is the same when the default is the level that runs, because the code does not say which one does.
- **TLS.** 13.9.0 had no entry for the 30 files that name a group with ML-KEM. 13.11.0 writes a `protocol` entry for each, with the right group in a property of its own. 13.12.0 also links each one to an algorithm entry, and in all 30 the link leads to the right parameter set. For a hybrid group such as `X25519MLKEM768` it is one step further, through `dependencies`.
- **A certificate beside the code no longer changes an entry's name or fields.** The entries of the parameter sets have the same name and the same fields in both scans, and no verdict changes. What does change is where the places are: beside the certificates, `cdx:crypto:sourceLocation` keeps one place per entry and `evidence.occurrences` has them all.

"Is anything below the highest level?", asked by `algorithmFamily` and `parameterSetIdentifier` of the 604 files that run a lower level, TLS and the 21 files that only name a level aside: 0 flagged with 13.9.0, 362 with 13.11.0, 388 with 13.12.0. With 13.12.0, 24 files at the highest level are flagged too: the defaults and the flags. And 12 of the 388 are flagged by the level of their default, not by their own.

## What is still not read

- Five ways to reach the function, with every way to write the name: taken by name on a later line, as a property of the `require` call, kept in a variable, re-exported by a file of the project, and `await import`. That is 240 of the 291 files with no entry.
- A name in a field of the class: 33 more.
- A name from another module, in the ES module and TypeScript lines: 15 more. A parameter default inside a method of a class: the last 3.

The tables by way are in `results.txt`. As in the note, the counts come from our lists of ways and are not rates.

## What is in the folder

| File | What it is |
| --- | --- |
| `retest.sh`, `results.txt` | Every step, and our run |
| `tables.mjs` | Reads the CBOMs against the lab's list of cases and prints the tables |
| `verdicts.csv` | One line per code file, with the verdict of each release. The verdict of a TLS file here is only what algorithm entries that point to the file say; the links are in the TLS table of `results.txt` |
| `cboms/` | Six CBOMs: `cases/` alone (`code-`) and with the certificates of `files/` beside it (`together-`), by each release |

```bash
sh retest.sh > results.txt 2>&1
```

It needs Docker and the three images: `docker pull ghcr.io/cdxgen/cdxgen:v13.9.0-arm64`, and the same with `v13.11.0-arm64` and `v13.12.0-arm64`. We ran it on macOS with Docker Desktop. On Linux, the user of the image (uid 1000) must be able to write to this folder; we did not run it there. Every container runs with the network off. Our run took about a minute.

The 967 cases were run and checked again before the scans, on the Node.js 26.15.1 and OpenSSL 3.5.10 of the 13.12.0 image, and the thirteen cases changed on purpose all failed the check.

One thing is read differently from the note: the files of an algorithm entry come from `cdx:crypto:sourceLocation` and from `evidence.occurrences`. When certificates sit beside the code, the new releases keep one place in the property and all of them in the standard field. The numbers of 13.9.0 are the same as in the note.
