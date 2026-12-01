<!--
Posted on 1 Dec 2026 (16:13:09 UTC) as https://github.com/CycloneDX/specification/discussions/1260#discussioncomment-20058097
(a reply in the thread of bhess's comment). The text below the comment is the second reply as posted, compared
with the page that day.
It answers two comments of 1 Dec 2026:
- Mehrn0ush, 15:13 UTC (https://github.com/CycloneDX/specification/discussions/1260#discussioncomment-20056805),
  who revised the suggestion (the intended role of the key, kept apart from observed behaviour; unknown when it
  depends on callers or code outside the analyzed component) and left one question open: how broadly to define
  "an execution of a cryptographic process", only protocol sessions or also application-level batches and keys
  generated once per process.
- bhess, 15:58 UTC (https://github.com/CycloneDX/specification/discussions/1260#discussioncomment-20057794), who
  agrees with a property under relatedCryptoMaterialProperties, "e.g. ephemerality with ephemeral | static", would
  leave out "unknown" because the property is optional, and suggests a separate usageLimit, noting that a TLS 1.3
  traffic key is ephemeral and still encrypts many records.
It went under bhess's comment. It gives what the lab measured on both points and takes no side: it
does not say whether unknown should stay, does not compare its files with his TLS traffic key (an application
batch is not a protocol session, and half of the 20 per-call files are key-agreement keys), and proposes no schema
change. The 68 is by the lab's per-operation count and by a rule applied by hand, and the reply says both. Every number comes from
../../results.txt and ../../oracle.json (final run of 1 Dec 2026): 68 files the code that makes the key does not
settle (48 the caller decides, 20 decided by other code of the project); 24 files with one key per operation in
every run, 20 with one key per call of main in every run, 48 that make one key per load of the module, 4 that
cache one key in a Map under a fixed name (one key with the calls in turn, eight with the calls at once), 96 that
read a stored value. The grid has no protocol session. Nothing was measured about a usage limit.
After it, Mehrn0ush (17:47 UTC, https://github.com/CycloneDX/specification/discussions/1260#discussioncomment-20060193)
agreed with bhess and argued for the value unknown: an absent property does not tell a consumer whether the
producer could not determine the classification or did not perform the analysis, and other optional enums carry
unknown (relatedCryptoMaterialProperties.type, lifecycleControl.automation); if it is left out, the description
could say that producers omit the property rather than guess. Both enums do end in other and unknown in the 2.0
draft (af522c0), and the first one in 1.7 too.
-->

Thanks, @bhess. Two things the lab measured that bear on this. They are counts on a grid I made up, not rates, and I am not arguing for either design.

**On leaving out `unknown`.** By a rule I applied by hand, the code that makes the key did not settle the value for 68 of the 216 files: in 48 the same file came out ephemeral with one caller and static with another, and in the rest the answer was in other code of the project. That is by the lab's per-operation count; with a process run as the unit, the 24 whose key bytes come from a caller remain. Whether such keys get a value or no property is the group's call.

**On the unit**, @Mehrn0ush's remaining question. The grid has a group at each granularity (operation, call, process) and no protocol session:

- **A key per operation**: 24 files, ephemeral under any reading.
- **A key per call of the entry point** (an application-level batch): 20 files. One key served all 8 operations when a call brought 8; it was 8 keys when a call brought one. Ephemeral if a batch is an execution; otherwise the caller decides.
- **A key per module load** (once per process): 48 files, and 4 more that cache one key in a `Map` while calls come in turn. Ephemeral only if a process run is an execution; then all 96 files that make their own key are ephemeral and only the 96 that read a stored value stay static. Measured inside one process only.

And agreed with @Mehrn0ush: the lab's 1-vs-8 count measures observed use; it is not a boundary for the schema.
