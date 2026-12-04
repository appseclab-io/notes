<!--
Posted by the founder on 4 Dec 2026, at 12:04 UTC:
https://github.com/badkeys/badkeys/issues/56#issuecomment-7410941352
The comment on GitHub and the body of this file are the same, character for character (779 characters).
The issue stays closed as completed.
The issue says "I will add the link here when the note is out": this keeps that promise, with the retest of
the fix (commit 5c0062b on main, not released: PyPI still has 0.0.22). Every number below is in
retest/badkeys-main-results.txt of this lab, at notes commit f3d0eb7. The three test files Hanno added in
5c0062b (tests/data/defect/fallback-*.crt) have the same DER as fixtures/*.crt here (checked 3 Dec 2026).
Item 2 of "Also seen" (an even exponent through DNSKEY and JWK passes rsainvalid) is still true on main and
is left out on purpose: on a closed issue it would get lost; if it is worth raising, it gets its own issue.
The text is ASCII only.
-->

The note and the lab are out, as promised:

- Note: https://www.appseclab.io/blog/020-weak-and-malformed-rsa-keys/
- Lab: https://github.com/appseclab-io/notes/tree/main/001-099/020-weak-and-malformed-rsa-keys

I ran the report's script again on main at 5c0062b (it still says 0.0.22). No call ends in a traceback any more, 0 of 35, and two certificates in one call both get an answer, with exit code 0. The certificates with e = 1 and e = 65,536 now come back as unsupported, and the one with the unused bit as unparseable. Output: https://github.com/appseclab-io/notes/blob/f3d0eb7d6e538a3061bdf440562bc6cc4f5b90eb/001-099/020-weak-and-malformed-rsa-keys/retest/badkeys-main-results.txt

Thank you for the fix, and for adding the report's three certificates to the test suite.
