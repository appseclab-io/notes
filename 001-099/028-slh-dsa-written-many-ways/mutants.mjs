// Checks the oracle: thirteen cases changed on purpose, in a copy of the lab, must
// fail it, and no other case may. Each change keeps the file name and the line of
// manifest.json, and makes the file run another set: another level, the other
// profile (s and f), the other hash (SHA2 and SHAKE), the pure set where the list
// says pre-hash, or a key of another set in a file of files/.
// Run it from this folder, in the Node.js of the cdxgen image: node mutants.mjs
import { execFileSync } from 'node:child_process';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const copy = mkdtempSync(join(tmpdir(), 'lab-028-mutants-'));
for (const name of ['cases', 'files', 'work', 'der.mjs', 'facts.mjs', 'oracle.mjs', 'manifest.json', 'manifest-files.json']) cpSync(join(HERE, name), join(copy, name), { recursive: true });

const swap = (from, to) => (text) => {
  if (!text.includes(from)) throw new Error(`${from} is not in the file`);
  return text.replaceAll(from, to);
};
// [file, what changes, the change]
const MUTANTS = [
  ['cases/grid/slh-dsa-sha2-192s/control--literal.js', '192 to 128', swap("'slh-dsa-sha2-192s'", "'slh-dsa-sha2-128s'")],
  ['cases/grid/slh-dsa-shake-256f/esm-dynamic--json-file.mjs', 'the JSON file of the folder is not read: a set of category 1 in its place', swap('settings.signature', "'slh-dsa-shake-128f'")],
  ['cases/grid/slh-dsa-sha2-128s/class--template-number.js', 'profile s to f', swap('${level}s', '${level}f')],
  ['cases/grid/slh-dsa-shake-192f/ts-by-name--joined.ts', 'hash SHAKE to SHA2', swap("'slh-dsa-shake-'", "'slh-dsa-sha2-'")],
  ['cases/grid/slh-dsa-sha2-256s/kept--environment-other-default.js', 'the default runs: the variable name is changed', swap('process.env.SIGNATURE_ALGORITHM', 'process.env.SIGNATURE_SET')],
  ['cases/grid/slh-dsa-shake-128s/by-name--lookup-object.js', 'the lookup takes category 5', swap('SIGNATURE_BY_CATEGORY[1]', 'SIGNATURE_BY_CATEGORY[5]')],
  ['cases/more/slh-dsa-sha2-192f--sign-context.js', 'the context is dropped when signing', swap("{ key: privateKey, context: Buffer.from('release') }", 'privateKey')],
  ['cases/negative/n03-refused-list.js', 'the key made is a refused set', swap("generateKeyPairSync('slh-dsa-sha2-256s')", "generateKeyPairSync('slh-dsa-sha2-128s')")],
  ['work/langs/java.jsonl', 'a Java run of pre-hash reports the pure identifier', (text) => {
    const lines = text.split('\n');
    const index = lines.findIndex((line) => line.includes('JcaHash_SHA2_192s.java'));
    const entry = JSON.parse(lines[index]);
    const out = JSON.parse(entry.stdout);
    const der = Buffer.from(out.spki, 'base64');
    der[der.indexOf(Buffer.from([0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03])) + 10] = 22;
    out.spki = der.toString('base64');
    lines[index] = JSON.stringify({ ...entry, stdout: JSON.stringify(out) });
    return lines.join('\n');
  }],
  ['work/langs/go.jsonl', 'a Go run of SLH-DSA-SHA2-128s reports a signature one byte short', (text) => text.split('\n').map((line) => {
    if (!line.includes('go/cmd/sha2-128s--constant/main.go')) return line;
    const entry = JSON.parse(line);
    return JSON.stringify({ ...entry, stdout: JSON.stringify({ ...JSON.parse(entry.stdout), signature: 7855 }) });
  }).join('\n')],
  ['work/langs/go.jsonl', 'a Go pre-hash run whose signature verifies as pure SLH-DSA', (text) => text.split('\n').map((line) => {
    if (!line.includes('go/cmd/shake-192f--prehash/main.go')) return line;
    const entry = JSON.parse(line);
    return JSON.stringify({ ...entry, stdout: JSON.stringify({ ...JSON.parse(entry.stdout), pureVerifies: true }) });
  }).join('\n')],
  ['work/langs/python.jsonl', 'a Python run names a SHAKE mechanism for a SHA2 file', (text) => text.replace(/("file":"python\/slh_dsa_sha2_256f__literal\.py".*?)SLH_DSA_PURE_SHA2_256F/, '$1SLH_DSA_PURE_SHAKE_256F')],
  ['files/slh-dsa-shake-192s.pub.pem', 'the public key of another set under the same name', () => readFileSync(join(HERE, 'files/slh-dsa-shake-256s.pub.pem'), 'utf8')],
];
const expected = new Set();
for (const [file, what, change] of MUTANTS) {
  const path = join(copy, file);
  writeFileSync(path, change(readFileSync(path, 'utf8')));
  const target = {
    'work/langs/java.jsonl': 'java/src/main/java/lab/JcaHash_SHA2_192s.java',
    'work/langs/go.jsonl': what.includes('pre-hash') ? 'go/cmd/shake-192f--prehash/main.go' : 'go/cmd/sha2-128s--constant/main.go',
    'work/langs/python.jsonl': 'python/slh_dsa_sha2_256f__literal.py',
  }[file];
  expected.add(target === undefined ? file.replace(/^cases\//, '') : target);
  console.log(`mutant: ${file}: ${what}`);
}
let output = '';
try {
  output = execFileSync(process.execPath, ['--disable-warning=ExperimentalWarning', join(copy, 'oracle.mjs'), '--jobs', '8'], { encoding: 'utf8', cwd: copy });
} catch (error) {
  output = error.stdout;
}
rmSync(copy, { recursive: true, force: true });
const failed = new Set(output.split('\n').filter((line) => line.startsWith('FAIL ')).map((line) => line.slice(5, line.indexOf(': '))));
const missed = [...expected].filter((file) => !failed.has(file));
const extra = [...failed].filter((file) => !expected.has(file));
console.log(`${expected.size} cases changed, ${failed.size} fail the oracle; missed ${missed.length}, others failing ${extra.length}`);
for (const file of missed) console.log(`  not caught: ${file}`);
for (const file of extra) console.log(`  fails but was not changed: ${file}`);
process.exitCode = missed.length || extra.length ? 1 : 0;
