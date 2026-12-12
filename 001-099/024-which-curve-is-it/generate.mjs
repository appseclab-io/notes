// Writes the cases. The grid: eight elliptic curves, each reached by the Node.js calls
// that take a curve name, each name written 16 ways. Around the grid: the same curve
// with other spellings, code that takes its curve from a key file or a JWK (no name in
// the code), and code that names curves without using them. Each case is one file
// that exports run(input). No comment in a case names its curve. What each case must
// do when run, and what a CBOM should say of it, goes to manifest.json.
//
// Run it from this folder: node generate.mjs
// It needs nothing but Node.js. The key and certificate files of files/ are made by
// make-files.sh inside the image: cases/ holds code only.
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const OUT = join(HERE, 'cases');
rmSync(OUT, { recursive: true, force: true });
const cases = [];

function write(file, text) {
  const full = join(OUT, file);
  mkdirSync(dirname(full), { recursive: true });
  writeFileSync(full, text.endsWith('\n') ? text : `${text}\n`);
}
const quote = (text) => `'${text}'`;

// ---------------------------------------------------------------------------
// The curves. `curve` is the canonical name the oracle and the verdicts use (the
// name of the CycloneDX registry entry), `bits` the size of the group order.
// ---------------------------------------------------------------------------
const CURVE = {
  'P-256': { curve: 'P-256', bits: 256, small: true },
  'P-384': { curve: 'P-384', bits: 384, small: false },
  'P-521': { curve: 'P-521', bits: 521, small: false },
  secp256k1: { curve: 'secp256k1', bits: 256, small: true },
  X25519: { curve: 'X25519', bits: 255, small: true },
  X448: { curve: 'X448', bits: 448, small: false },
  Ed25519: { curve: 'Ed25519', bits: 255, small: true },
  Ed448: { curve: 'Ed448', bits: 448, small: false },
};

// A name as one call writes it, split where the size sits: prefix + size + suffix.
const name = (curve, prefix, size, suffix = '') => ({ ...CURVE[curve], text: `${prefix}${size}${suffix}`, prefix, size, suffix });

// ---------------------------------------------------------------------------
// The uses: the Node.js calls that take a curve name. Each has the curves it accepts,
// spelled as the call wants them. `another(i)` is the curve the ways that name two
// put beside it: the next one of the list.
// ---------------------------------------------------------------------------
const USES = [
  {
    use: 'ec-key-pair',
    what: 'Make an elliptic-curve key pair',
    names: [name('P-256', 'prime', 256, 'v1'), name('P-384', 'secp', 384, 'r1'), name('P-521', 'secp', 521, 'r1'), name('secp256k1', 'secp', 256, 'k1')],
    call: (expr) => `crypto.generateKeyPairSync('ec', { namedCurve: ${expr} })`,
  },
  {
    use: 'ecdh',
    what: 'Make an ECDH key',
    names: [name('P-256', 'prime', 256, 'v1'), name('P-384', 'secp', 384, 'r1'), name('P-521', 'secp', 521, 'r1'), name('secp256k1', 'secp', 256, 'k1')],
    call: (expr) => `crypto.createECDH(${expr})`,
  },
  {
    use: 'okp-key-pair',
    what: 'Make a key pair of an Edwards or Montgomery curve',
    names: [name('X25519', 'x', 25519), name('X448', 'x', 448), name('Ed25519', 'ed', 25519), name('Ed448', 'ed', 448)],
    call: (expr) => `crypto.generateKeyPairSync(${expr})`,
  },
  {
    use: 'webcrypto-ec',
    what: 'Make an ECDSA key pair with WebCrypto',
    names: [name('P-256', 'P-', 256), name('P-384', 'P-', 384), name('P-521', 'P-', 521)],
    call: (expr) => `crypto.webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: ${expr} }, true, ['sign', 'verify'])`,
    async: true,
  },
  {
    use: 'webcrypto-okp',
    what: 'Make a key pair with WebCrypto',
    names: [name('X25519', 'X', 25519), name('X448', 'X', 448), name('Ed25519', 'Ed', 25519), name('Ed448', 'Ed', 448)],
    call: (expr) => `crypto.webcrypto.subtle.generateKey({ name: ${expr} }, true, ${'X'}`,
    async: true,
  },
];
// WebCrypto: X25519 and X448 derive, Ed25519 and Ed448 sign.
USES[4].call = (expr, item) => `crypto.webcrypto.subtle.generateKey({ name: ${expr} }, true, ${item.curve.startsWith('X') ? "['deriveBits']" : "['sign', 'verify']"})`;

// ---------------------------------------------------------------------------
// The 16 ways to write the name, the same 16 as in the lab of note 021, adapted to
// curve names. `alsoNames` lists the other curves the text names.
// ---------------------------------------------------------------------------
const VALUES = [
  { way: 'literal', how: 'The control: the name written in the call', make: () => ({}) },
  { way: 'constant', how: 'The name in a constant of the file', make: (n) => ({ pre: `const CURVE = ${quote(n.text)};`, expr: 'CURVE' }) },
  { way: 'variable', how: 'The name in a variable set on another line', make: (n) => ({ inner: ['let curve;', `curve = ${quote(n.text)};`], expr: 'curve' }) },
  { way: 'environment', how: 'The name from an environment variable the run does not set, with the same name as the default', make: (n) => ({ expr: `process.env.CURVE_NAME || ${quote(n.text)}` }) },
  {
    way: 'environment-other-default',
    how: 'The name from an environment variable the run sets. The default in the code is another curve',
    make: (n, o) => ({ expr: `process.env.CURVE_NAME || ${quote(o.text)}`, env: { CURVE_NAME: n.text }, alsoNames: [o.curve] }),
  },
  { way: 'template-number', how: 'The name in a template literal, with the size as a number', make: (n) => ({ inner: [`const size = ${n.size};`], expr: `\`${n.prefix}\${size}${n.suffix}\`` }) },
  { way: 'joined', how: 'The name as two strings joined with +', make: (n) => ({ expr: `${quote(n.prefix)} + ${quote(`${n.size}${n.suffix}`)}` }) },
  {
    way: 'lookup-object',
    how: 'The name looked up in an object of the file, by its position',
    make: (n, o, list, i) => ({ pre: `const CURVES = { ${list.map((x, k) => `${['a', 'b', 'c', 'd'][k]}: ${quote(x.text)}`).join(', ')} };`, expr: `CURVES.${['a', 'b', 'c', 'd'][i]}`, alsoNames: list.filter((x) => x !== n).map((x) => x.curve) }),
  },
  { way: 'one-of-two', how: 'One of two names, by a flag the run leaves unset', make: (n, o) => ({ param: 'fallback', expr: `fallback ? ${quote(o.text)} : ${quote(n.text)}`, alsoNames: [o.curve] }) },
  { way: 'parameter-default', how: 'The name in a parameter with a default value', make: (n) => ({ param: `curve = ${quote(n.text)}`, expr: 'curve' }) },
  { way: 'function-return', how: 'The name returned by a function of the file', make: (n) => ({ pre: `function curveName() {\n  return ${quote(n.text)};\n}`, expr: 'curveName()' }) },
  { way: 'json-file', how: 'The name from a JSON file of the project', make: () => ({ imports: "const settings = require('./settings.json');", expr: 'settings.curve' }), json: true },
  { way: 'other-file', how: 'The name from another module of the project', make: () => ({ imports: "const settings = require('./settings.js');", expr: 'settings.curve' }), module: true },
  { way: 'class-field', how: 'The name in a field of a class', make: (n) => ({ pre: `class Settings {\n  constructor() {\n    this.curve = ${quote(n.text)};\n  }\n}`, expr: 'new Settings().curve' }) },
  {
    way: 'list-index',
    how: 'The name as an item of a list of the file, by its index',
    make: (n, o, list, i) => ({ pre: `const CURVES = [${list.map((x) => quote(x.text)).join(', ')}];`, expr: `CURVES[${i}]`, alsoNames: list.filter((x) => x !== n).map((x) => x.curve) }),
  },
  { way: 'string-method', how: 'The name with a string method called on it', make: (n) => ({ expr: `${quote(` ${n.text} `)}.trim()` }) },
];

// One file: the imports, then run(input) that returns what the call made.
function render(use, item, value, written) {
  const lines = ["const crypto = require('node:crypto');"];
  if (written.imports) lines.push(written.imports);
  lines.push('');
  if (written.pre) lines.push(written.pre, '');
  const params = written.param ? `_input, ${written.param}` : '';
  lines.push(`${use.async ? 'async ' : ''}function run(${params}) {`);
  for (const line of written.inner ?? []) lines.push(`  ${line}`);
  lines.push(`  return ${use.call(written.expr ?? quote(item.text), item)};`, '}', '', 'module.exports = { run };');
  return lines.join('\n');
}

// The grid
for (const use of USES) {
  use.names.forEach((item, i) => {
    const other = use.names[(i + 1) % use.names.length];
    for (const value of VALUES) {
      const written = value.make(item, other, use.names, i);
      const folder = `grid/${use.use}/curve-${'abcd'[i]}/${value.way}`;
      write(`${folder}/case.js`, render(use, item, value, written));
      if (value.json) write(`${folder}/settings.json`, JSON.stringify({ curve: item.text }, null, 2));
      if (value.module) write(`${folder}/settings.js`, `module.exports = { curve: ${quote(item.text)} };`);
      cases.push({
        file: `${folder}/case.js`, group: 'grid', use: use.use, way: value.way, how: value.how, written: item.text,
        expect: { curve: item.curve, bits: item.bits, small: item.small, env: written.env, alsoNames: written.alsoNames ?? [] },
      });
    }
  });
}

// ---------------------------------------------------------------------------
// Spellings: one curve, every name the call accepts (or refuses: the oracle says),
// written as a literal.
// ---------------------------------------------------------------------------
// Node.js 26 refuses the other spellings: 'secp256r1' in generateKeyPairSync, 'P-256' and
// 'P-384' in createECDH, and any upper-case name in generateKeyPairSync('x25519'). The
// oracle showed it; they are not cases, because they make no key.
const SPELLINGS = [
  ['ec-key-pair', 'P-256', ['prime256v1', 'P-256']],
  ['ec-key-pair', 'P-384', ['secp384r1', 'P-384']],
  ['ec-key-pair', 'P-521', ['secp521r1', 'P-521']],
];
for (const [useName, curve, spellings] of SPELLINGS) {
  const use = USES.find((u) => u.use === useName);
  spellings.forEach((text, j) => {
    const folder = `spelling/${useName}/${'abc'[SPELLINGS.findIndex((x) => x[1] === curve)]}-${j + 1}`;
    write(`${folder}/case.js`, render(use, { text, curve }, VALUES[0], {}));
    cases.push({ file: `${folder}/case.js`, group: 'spelling', use: useName, way: 'literal', written: text, expect: { curve, ...pick(curve), alsoNames: [] } });
  });
}
function pick(curve) {
  return { bits: CURVE[curve].bits, small: CURVE[curve].small };
}

// ---------------------------------------------------------------------------
// Access: WebCrypto reached three ways, the name written as a literal. The grid uses
// crypto.webcrypto.subtle; Node.js also has subtle on the module and on globalThis.
// ---------------------------------------------------------------------------
const ACCESS = [
  ['webcrypto', "const crypto = require('node:crypto');", 'crypto.webcrypto.subtle'],
  ['module-subtle', "const crypto = require('node:crypto');", 'crypto.subtle'],
  ['global-subtle', '', 'globalThis.crypto.subtle'],
];
const ACCESS_KEYS = [
  ['P-256', "{ name: 'ECDSA', namedCurve: 'P-256' }", "['sign', 'verify']"],
  ['P-384', "{ name: 'ECDSA', namedCurve: 'P-384' }", "['sign', 'verify']"],
  ['P-256', "{ name: 'ECDH', namedCurve: 'P-256' }", "['deriveBits']", 'ecdh'],
  ['X25519', "{ name: 'X25519' }", "['deriveBits']"],
  ['Ed25519', "{ name: 'Ed25519' }", "['sign', 'verify']"],
];
for (const [access, head, subtle] of ACCESS) {
  for (const [curve, algorithm, usages, tag] of ACCESS_KEYS) {
    const folder = `access/${access}/key-${ACCESS_KEYS.findIndex((x) => x[0] === curve && x[3] === tag) + 1}`;
    write(`${folder}/case.js`, [...(head ? [head, ''] : []), 'async function run() {', `  return ${subtle}.generateKey(${algorithm}, true, ${usages});`, '}', '', 'module.exports = { run };'].join('\n'));
    cases.push({ file: `${folder}/case.js`, group: 'access', use: access, way: 'literal', expect: { curve, ...pick(curve), alsoNames: [] } });
  }
}

// ---------------------------------------------------------------------------
// No name in the code: the curve is in a key file, a certificate or a JWK the code
// reads. The files are those of files/, copied beside the case by run.sh.
// ---------------------------------------------------------------------------
const UNNAMED = [
  ['sign-with-key-file', 'Sign with a private key read from a PEM file', (f) => `const key = crypto.createPrivateKey(fs.readFileSync(path.join(__dirname, ${quote(`${f}.key`)})));\n  return crypto.sign(null, Buffer.from('message'), key);`],
  ['verify-with-certificate', 'Verify with the public key of a certificate', (f) => `const cert = new crypto.X509Certificate(fs.readFileSync(path.join(__dirname, ${quote(`${f}.crt`)})));\n  return cert.publicKey;`],
  ['jwk-file', 'Import a public key from a JWK file', (f) => `const jwk = JSON.parse(fs.readFileSync(path.join(__dirname, ${quote(`${f}.jwk.json`)}), 'utf8'));\n  return crypto.createPublicKey({ key: jwk, format: 'jwk' });`],
  ['ecdh-generic-curve', 'ECDH with a curve name the caller passes', () => 'return crypto.createECDH(input.curve);'],
];
const FILE_CURVES = ['P-256', 'P-384', 'P-521', 'secp256k1', 'X25519', 'X448', 'Ed25519', 'Ed448'];
// Files are named by number, never by curve: a scanner must not read the curve off a name.
const FILE_ID = Object.fromEntries(FILE_CURVES.map((c, i) => [c, `f${i + 1}`]));
for (const [kind, what, body] of UNNAMED) {
  for (const curve of FILE_CURVES) {
    if (kind === 'sign-with-key-file' && curve.startsWith('X')) continue; // X25519 and X448 do not sign
    if (kind === 'verify-with-certificate' && curve.startsWith('X')) continue; // a certificate needs a key that signs (self-signed)
    if (kind === 'ecdh-generic-curve' && !['P-256', 'P-384', 'P-521', 'secp256k1'].includes(curve)) continue;
    const file = FILE_ID[curve];
    const folder = `unnamed/${kind}/${file}`;
    const lines = ["const crypto = require('node:crypto');", "const fs = require('node:fs');", "const path = require('node:path');", '', 'function run(input) {', `  ${body(file)}`, '}', '', 'module.exports = { run };'];
    write(`${folder}/case.js`, lines.join('\n'));
    const ecdhName = { 'P-256': 'prime256v1', 'P-384': 'secp384r1', 'P-521': 'secp521r1', secp256k1: 'secp256k1' }[curve];
    cases.push({
      file: `${folder}/case.js`, group: 'unnamed', use: kind, way: kind, how: what, needs: kind === 'ecdh-generic-curve' ? [] : [`${file}.${kind === 'jwk-file' ? 'jwk.json' : kind === 'sign-with-key-file' ? 'key' : 'crt'}`],
      input: kind === 'ecdh-generic-curve' ? { curve: ecdhName } : undefined,
      expect: { curve, ...pick(curve), alsoNames: [] },
    });
  }
}

// ---------------------------------------------------------------------------
// Negatives: curve names in text that makes no key.
// ---------------------------------------------------------------------------
const NEGATIVE = [
  ['log-line', "console.log('using prime256v1 and secp384r1 and x25519');\n  return null;", ['P-256', 'P-384', 'X25519']],
  ['supported-list', "const SUPPORTED = ['prime256v1', 'secp384r1', 'secp521r1', 'ed25519'];\n  return SUPPORTED.length;", ['P-256', 'P-384', 'P-521', 'Ed25519']],
  ['get-curves', "return crypto.getCurves().includes('prime256v1');", ['P-256']],
  ['error-message', "throw new Error('secp256k1 is not allowed here');", ['secp256k1']],
  ['object-key', "const docs = { 'P-256': 'NIST curve', Ed448: 'Edwards curve' };\n  return Object.keys(docs);", ['P-256', 'Ed448']],
  ['comparison', "return input === 'secp521r1';", ['P-521']],
];
for (const [kind, body, names] of NEGATIVE) {
  const folder = `negative/${kind}`;
  write(`${folder}/case.js`, ["const crypto = require('node:crypto');", '', 'function run(input) {', `  ${body}`, '}', '', 'module.exports = { run };'].join('\n'));
  cases.push({ file: `${folder}/case.js`, group: 'negative', use: kind, way: kind, expect: { negative: true, names } });
}

write('package.json', JSON.stringify({ name: 'which-curve-is-it', version: '1.0.0', private: true, description: 'Cases of the lab of note 024', license: 'Apache-2.0' }, null, 2));
write('package-lock.json', JSON.stringify({ name: 'which-curve-is-it', version: '1.0.0', lockfileVersion: 3, requires: true, packages: { '': { name: 'which-curve-is-it', version: '1.0.0', license: 'Apache-2.0' } } }, null, 2));
writeFileSync(join(HERE, 'manifest.json'), `${JSON.stringify({ curves: CURVE, files: FILE_ID, cases }, null, 2)}\n`);
const by = (key) => Object.entries(cases.reduce((acc, c) => ({ ...acc, [c[key]]: (acc[c[key]] ?? 0) + 1 }), {})).map(([k, v]) => `${k} ${v}`).join(', ');
console.log(`${cases.length} cases: ${by('group')}`);
