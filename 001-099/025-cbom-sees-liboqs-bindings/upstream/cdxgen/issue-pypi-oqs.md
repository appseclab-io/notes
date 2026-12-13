<!-- Posted 11/12/2026 at 17:56 UTC as https://github.com/cdxgen/cdxgen/issues/5044. cdxgen issue. Title: Python: module `oqs` becomes `pkg:pypi/oqs@latest`; it is installed by liboqs-python, and `oqs` on PyPI is another project. "AI use" section already in the post. Copied from GitHub on 12/12/2026, 00:37 UTC. -->

The module `oqs` is installed by the PyPI package `liboqs-python` (Open Quantum Safe). `data/pypi-pkg-aliases.json` has no `oqs`, so `getPyModules` takes the module's name for the package's.

Reproduction: the folder we scanned has `requirements.txt` with `liboqs-python==0.16.0.2` and 74 programs; 70 import `oqs` (58 `import oqs`, 12 `from oqs import …`), for example (trimmed from `p001.py`):

```python
import oqs

with oqs.KeyEncapsulation("ML-KEM-512") as kem:
    public_key = kem.generate_keypair()
```

`cbom -t python --spec-version 1.7` (13.9.0 image and master cdb9f7a, network off, the wheel from a local `PIP_FIND_LINKS`) writes two components:

```
pkg:pypi/liboqs-python@0.16.0.2   scope optional
pkg:pypi/oqs@latest               scope required
  evidence.identity: field version, source-code-analysis, confidence 0, "Module oqs"
```

Two things:

1. `oqs` on PyPI is a different project, "OQS (Open Quick Script)", 0.10.2 (`https://pypi.org/pypi/oqs/json`, 9 December 2026). Our scans ran offline, so `oqs` stayed at `latest`; with the network on, `getPyMetadata` would look the name up, which is the case #4818 describes for guessed names. We did not measure that.
2. In this scan cdxgen had installed liboqs-python in its own virtual environment, and the installed package's `RECORD` (`liboqs_python-0.16.0.2.dist-info/RECORD`) lists `oqs/__init__.py`. So the module-to-package mapping was on disk.

Suggested: add `"oqs": "liboqs-python"` to `pypi-pkg-aliases.json`. More generally, when a virtual environment is there, map imported modules to installed distributions through `RECORD` (this wheel has no `top_level.txt`) before falling back to the module name.

Related: #4818 (lookups of names guessed from imports), #3709 (same fallback message).

Credits: liboqs-python is by the Open Quantum Safe project.

### AI use

`ai-copilot`. The scans and this text were made with an AI coding assistant (Claude) and reviewed by me. Every run quoted here ran on my machine.
