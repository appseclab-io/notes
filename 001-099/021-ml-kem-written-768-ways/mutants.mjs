// Checks the oracle. It copies the cases to another folder, changes thirteen of
// them so that each runs something else than the list says (another level,
// another group, a group with no ML-KEM beside the one named, a key of another
// set under the same file name), runs oracle.mjs there, and compares what the
// oracle fails with what was changed. An oracle that passes everything would
// pass these too.
//
// usage: node mutants.mjs <folder to write the copy to>
import { spawnSync } from 'node:child_process';
import { copyFileSync, cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const [target] = process.argv.slice(2);
if (!target) {
  console.log('usage: node mutants.mjs <folder to write the copy to>');
  process.exit(1);
}
rmSync(target, { recursive: true, force: true });
mkdirSync(target, { recursive: true });
for (const name of ['oracle.mjs', 'der.mjs', 'facts.mjs', 'manifest.json', 'manifest-files.json']) copyFileSync(join(HERE, name), join(target, name));
for (const folder of ['cases', 'files']) cpSync(join(HERE, folder), join(target, folder), { recursive: true });

// file, what is there, what is written instead, what the change is
const CHANGES = [
  ['grid/ml-kem-768/control--literal.js', "'ml-kem-768'", "'ml-kem-512'", 'another level in the call'],
  ['grid/ml-kem-1024/esm-default--constant.mjs', "'ml-kem-1024'", "'ml-kem-768'", 'another level in the constant'],
  ['grid/ml-kem-512/kept--environment-other-default.js', 'process.env.KEM_ALGORITHM || ', '', 'the variable the run sets is not read'],
  ['grid/ml-kem-768/ts-default--environment.ts', "'ml-kem-768'", "'ml-kem-1024'", 'another level as the default, with the variable not set'],
  ['ml-dsa/ml-dsa-87/control--list-index.js', 'SIGNATURES[2]', 'SIGNATURES[1]', 'another item of the list'],
  ['webcrypto/ml-kem-512/global.js', 'ML-KEM-512', 'ML-KEM-768', 'another level through WebCrypto'],
  ['tls/x25519mlkem768--server-option.js', "'X25519MLKEM768'", "'SecP256r1MLKEM768'", 'another group of the same level'],
  ['tls/mlkem768--https-server.js', "'MLKEM768'", "'MLKEM768:X25519'", 'the server also accepts a group with no ML-KEM'],
  ['tls/mlkem1024--client-option.js', "'MLKEM1024'", "'MLKEM1024:X25519'", 'the client also offers a group with no ML-KEM'],
  ['unwritten/u03-tls-server--no-group-named.js', 'tls.createServer({ key, cert })', "tls.createServer({ key, cert, ecdhCurve: 'X25519' })", 'the server that names no group names X25519'],
  ['negative/n03-refused-list.js', "generateKeyPairSync('ml-kem-1024')", "generateKeyPairSync('ml-kem-768')", 'the file makes a level it says it refuses'],
  ['negative/n16-tls-comment.js', "ecdhCurve: 'X25519'", "ecdhCurve: 'X25519MLKEM768:X25519'", 'the server accepts the group it names only in a comment'],
];
for (const [file, from, to] of CHANGES) {
  const path = join(target, 'cases', file);
  const text = readFileSync(path, 'utf8');
  if (!text.includes(from)) throw new Error(`${file}: nothing to change`);
  writeFileSync(path, text.replace(from, to));
}
copyFileSync(join(target, 'files/ml-kem-512.pub'), join(target, 'files/ml-kem-768.pub'));
CHANGES.push(['files/ml-kem-768.pub', '', '', 'a key of another set under the name of this file']);

const run = spawnSync(process.execPath, [...process.execArgv, join(target, 'oracle.mjs')], { encoding: 'utf8' });
const failed = run.stdout.split('\n').filter((line) => line.startsWith('FAILED ')).map((line) => line.slice(7).split(':')[0]);
for (const [file, , , what] of CHANGES) console.log(`${failed.includes(file) ? 'failed by the oracle' : 'PASSED BY THE ORACLE'}  ${file}: ${what}`);
const others = failed.filter((file) => !CHANGES.some(([changed]) => changed === file));
const caught = CHANGES.filter(([file]) => failed.includes(file)).length;
console.log(`${run.stdout.trim().split('\n').pop()}`);
console.log(`the oracle failed ${caught} of the ${CHANGES.length} cases changed on purpose, and ${others.length} of the cases left alone${others.length ? `: ${others.join(', ')}` : ''}`);
process.exit(caught === CHANGES.length && others.length === 0 ? 0 : 1);
