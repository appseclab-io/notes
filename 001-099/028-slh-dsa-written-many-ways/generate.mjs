// Writes the cases. The grid: SLH-DSA at its twelve parameter sets of FIPS 205,
// each written with 16 ways to reach the key generator and 16 ways to write the
// name of the set, every combination: 12 x 16 x 16 = 3,072 files. Around the grid:
// ways that did not fit it, signing with the set in the key only, Java with
// Bouncy Castle, Go with CIRCL, Python with liboqs, and code that names a set
// without using it. Each Node.js case is one file that exports run(input). In the
// cases that use a set, the set is in the code only: no comment names it. The
// list of what was written, with what each case must do when run and what a CBOM
// should say of it, goes to manifest.json.
//
// Run it from this folder: node generate.mjs
// The key and certificate files of files/ are made by make-files.mjs, not here.
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const OUT = join(HERE, 'cases');
const cases = [];
const grids = [];
const tables = [];

// Every folder this script writes is made again from nothing.
for (const group of ['grid', 'more', 'unwritten', 'negative', 'java/src', 'go/cmd', 'python']) rmSync(join(OUT, group), { recursive: true, force: true });
function write(file, text) {
  const full = join(OUT, file);
  mkdirSync(dirname(full), { recursive: true });
  writeFileSync(full, text.endsWith('\n') ? text : `${text}\n`);
}

const EXTENSION = { cjs: 'js', esm: 'mjs', ts: 'ts' };
const quote = (text) => `'${text}'`;

import { SETS, SET_NAMES } from './facts.mjs';

// ---------------------------------------------------------------------------
// The parameter sets. A set is a hash (SHA2 or SHAKE), a level (128, 192, 256)
// and a profile (s, small signatures, or f, fast signing). The ways that name two
// sets put beside each one the set of the same hash and profile at another level:
// 128 gets 256, 192 gets 128, 256 gets 192. So every set of category 3 or 5 has a
// set of category 1, which the ABIN does not accept, somewhere in its text, and the
// sets of category 1 have one of category 5.
// ---------------------------------------------------------------------------
const LEVELS = ['128', '192', '256'];
const ANOTHER = { 128: '256', 192: '128', 256: '192' };
const setOf = (hash, level, profile) => `slh-dsa-${hash.toLowerCase()}-${level}${profile}`;
const expectOf = (set) => ({ family: 'SLH-DSA', set, level: SETS[set].level, hash: SETS[set].hash, profile: SETS[set].profile, category: SETS[set].category });

function keyPair(set) {
  const facts = SETS[set];
  const list = LEVELS.map((level) => setOf(facts.hash, level, facts.profile));
  const item = (name) => ({ set: name, level: SETS[name].level, category: SETS[name].category });
  return {
    set,
    standard: facts.standard,
    level: facts.level,
    profile: facts.profile,
    category: facts.category,
    list: list.map(item),
    index: list.indexOf(set),
    another: item(setOf(facts.hash, ANOTHER[facts.level], facts.profile)),
    folder: set,
    title: `${facts.standard}: generateKeyPairSync('${set}')`,
    what: 'Make an SLH-DSA key pair',
    member: 'generateKeyPairSync',
    renamed: 'newKeyPair',
    kept: 'makeKeys',
    className: 'KeyMaker',
    prefix: `slh-dsa-${facts.hash.toLowerCase()}-`,
    constant: 'SIGNATURE',
    env: 'SIGNATURE_ALGORITHM',
    key: 'signature',
    table: 'SIGNATURE_BY_CATEGORY',
    names: 'SIGNATURES',
    function: 'signatureName',
    call: (fn, name) => `${fn}(${name ?? quote(set)})`,
    expect: expectOf(set),
  };
}

// ---------------------------------------------------------------------------
// One file of a case, from a use, a way to reach the function and a way to write
// the name. The format of the file (cjs, esm or ts) comes with the way to reach.
// It returns the text, and what the way to write asks of the run: an environment
// variable to set, and the other levels the text names.
// ---------------------------------------------------------------------------
function render(use, access, value) {
  const { format } = access;
  const esm = format !== 'cjs';
  const ts = format === 'ts';
  const written = value.make(use, format);
  // What the way to write the name imports goes right after the imports of the way to reach.
  const [imports, ...later] = (access.head ? access.head(use) : '').split('\n\n');
  const head = [[imports, written.imports ?? ''].filter(Boolean).join('\n'), ...later].filter(Boolean).join('\n\n');
  const extra = ts ? written.paramTs ?? written.param : written.param;
  const input = extra ? (ts ? '_input: unknown' : '_input') : '';
  const params = [input, extra].filter(Boolean).join(', ');
  const inner = [...(access.inner ? access.inner(use) : []), ...(written.inner ?? [])];
  const body = [...inner, `return ${use.call(access.ref(use), written.expr)};`];
  const isAsync = access.async ? 'async ' : '';
  const lines = [];
  if (head) lines.push(head, '');
  lines.push(`// ${use.what}. ${access.how}. ${value.how}.`);
  if (written.pre) lines.push(written.pre, '');
  if (access.isClass || written.fields) {
    lines.push(`class ${use.className} {`);
    if (written.fields) {
      if (ts) lines.push(`  ${written.fields.name}: ${written.fields.type};`, '');
      lines.push('  constructor() {', `    this.${written.fields.name} = ${written.fields.value};`, '  }', '');
    }
    lines.push(`  ${isAsync}run(${params}) {`, ...body.map((line) => `    ${line}`), '  }', '}', '');
    if (esm) lines.push(`export function run(...args${ts ? ': unknown[]' : ''}) {`, `  return new ${use.className}().run(...args);`, '}');
    else lines.push(`module.exports = { run: (...args) => new ${use.className}().run(...args) };`);
  } else {
    lines.push(`${esm ? 'export ' : ''}${isAsync}function run(${params}) {`, ...body.map((line) => `  ${line}`), '}');
    if (!esm) lines.push('', 'module.exports = { run };');
  }
  const asked = {};
  if (written.env) asked.env = written.env;
  if (written.alsoNames) asked.alsoNames = written.alsoNames;
  return { text: lines.join('\n'), asked };
}

// ---------------------------------------------------------------------------
// The 16 ways to write the name of the set, and with it the level.
// ---------------------------------------------------------------------------
const settingsFile = (format) => (format === 'cjs' ? "const settings = require('./settings.js');" : "import settings from './settings.mjs';");
const jsonFile = (format) => (format === 'cjs' ? "const settings = require('./settings.json');" : "import settings from './settings.json' with { type: 'json' };");
const others = (use) => use.list.filter((item) => item.set !== use.set).map((item) => item.set);
const LITERAL = { name: 'literal', how: 'The control: the name written in the call', make: () => ({}) };
const VALUES = [
  LITERAL,
  { name: 'constant', how: 'The name in a constant of the file', make: (u) => ({ pre: `const ${u.constant} = ${quote(u.set)};`, expr: u.constant }) },
  { name: 'variable', how: 'The name in a variable set on another line', make: (u) => ({ inner: ['let type;', `type = ${quote(u.set)};`], expr: 'type' }) },
  { name: 'environment', how: 'The name from an environment variable the run does not set, with the same name as the default', make: (u) => ({ expr: `process.env.${u.env} || ${quote(u.set)}` }) },
  {
    name: 'environment-other-default',
    how: 'The name from an environment variable the run sets. The default in the code is another level',
    make: (u) => ({ expr: `process.env.${u.env} || ${quote(u.another.set)}`, env: { [u.env]: u.set }, alsoNames: [u.another.set] }),
  },
  { name: 'template-number', how: 'The name in a template literal, with the level as a number', make: (u) => ({ inner: [`const level = ${u.level};`], expr: `\`${u.prefix}\${level}${u.profile}\`` }) },
  { name: 'joined', how: 'The name as two strings joined with +', make: (u) => ({ expr: `${quote(u.prefix)} + ${quote(u.level + u.profile)}` }) },
  {
    name: 'lookup-object',
    how: 'The name looked up in an object of the file, by its NIST category',
    make: (u) => ({ pre: `const ${u.table} = { ${u.list.map((item) => `${item.category}: ${quote(item.set)}`).join(', ')} };`, expr: `${u.table}[${u.category}]`, alsoNames: others(u) }),
  },
  {
    name: 'one-of-two',
    how: 'One of two names, by a flag the run leaves unset',
    make: (u) => ({ param: 'fallback', paramTs: 'fallback?: boolean', expr: `fallback ? ${quote(u.another.set)} : ${quote(u.set)}`, alsoNames: [u.another.set] }),
  },
  { name: 'parameter-default', how: 'The name in a parameter with a default value', make: (u) => ({ param: `type = ${quote(u.set)}`, expr: 'type' }) },
  { name: 'function-return', how: 'The name returned by a function of the file', make: (u) => ({ pre: `function ${u.function}() {\n  return ${quote(u.set)};\n}`, expr: `${u.function}()` }) },
  { name: 'json-file', how: 'The name from a JSON file of the project', make: (u, format) => ({ imports: jsonFile(format), expr: `settings.${u.key}` }) },
  { name: 'other-file', how: 'The name from another module of the project', make: (u, format) => ({ imports: settingsFile(format), expr: `settings.${u.key}` }) },
  { name: 'class-field', how: 'The name in a field of the class', make: (u) => ({ fields: { name: 'type', type: 'string', value: quote(u.set) }, expr: 'this.type' }) },
  {
    name: 'list-index',
    how: 'The name as an item of a list of the file, by its index',
    make: (u) => ({ pre: `const ${u.names} = [${u.list.map((item) => quote(item.set)).join(', ')}];`, expr: `${u.names}[${u.index}]`, alsoNames: others(u) }),
  },
  { name: 'standard-spelling', how: 'The name as the standard writes it, turned to lower case in the call', make: (u) => ({ expr: `${quote(u.standard)}.toLowerCase()` }) },
];

// ---------------------------------------------------------------------------
// Ways to reach a function of node:crypto. The first 16 are the lines of the
// grid, the same 16 as in the lab of note 018. The other seven go to cases/more/.
// ---------------------------------------------------------------------------
const way = (format) => (name, how, head, ref, more = {}) => ({ name, how, format, head, ref, ...more });
const cjs = way('cjs');
const esm = way('esm');
const ts = way('ts');
const NODE = {
  control: cjs('control', "The control: const crypto = require('node:crypto')", () => "const crypto = require('node:crypto');", (u) => `crypto.${u.member}`),
  noPrefix: cjs('no-prefix', "require('crypto'), without the node: prefix", () => "const crypto = require('crypto');", (u) => `crypto.${u.member}`),
  byName: cjs('by-name', 'The function taken by name from the module', (u) => `const { ${u.member} } = require('node:crypto');`, (u) => u.member),
  byNameLater: cjs('by-name-later', 'The function taken by name on a later line', (u) => `const crypto = require('node:crypto');\n\nconst { ${u.member} } = crypto;`, (u) => u.member),
  requireProperty: cjs('require-property', 'The function as a property of the require call', (u) => `const ${u.member} = require('node:crypto').${u.member};`, (u) => u.member),
  kept: cjs('kept', 'The function kept in a variable', (u) => `const crypto = require('node:crypto');\n\nconst ${u.kept} = crypto.${u.member};`, (u) => u.kept),
  inPlace: cjs('in-place', 'No name for the module: the require call used in place', () => '', (u) => `require('node:crypto').${u.member}`),
  inside: cjs('inside', 'require inside the function', () => '', (u) => `crypto.${u.member}`, { inner: () => ["const crypto = require('node:crypto');"] }),
  inClass: cjs('class', 'Inside a method of a class', () => "const crypto = require('node:crypto');", (u) => `crypto.${u.member}`, { isClass: true }),
  reExported: cjs('re-exported', 'The module re-exported by a file of the project', () => "const crypto = require('./lib/crypto.js');", (u) => `crypto.${u.member}`),
  esmDefault: esm('esm-default', 'ES module, default import', () => "import crypto from 'node:crypto';", (u) => `crypto.${u.member}`),
  esmByName: esm('esm-by-name', 'ES module, the function imported by name', (u) => `import { ${u.member} } from 'node:crypto';`, (u) => u.member),
  esmNamespace: esm('esm-namespace', 'ES module, namespace import', () => "import * as crypto from 'node:crypto';", (u) => `crypto.${u.member}`),
  esmDynamic: esm('esm-dynamic', 'ES module, await import inside the function', () => '', (u) => `crypto.${u.member}`, { async: true, inner: () => ["const crypto = await import('node:crypto');"] }),
  tsByName: ts('ts-by-name', 'TypeScript, the function imported by name', (u) => `import { ${u.member} } from 'node:crypto';`, (u) => u.member),
  tsDefault: ts('ts-default', 'TypeScript, default import', () => "import crypto from 'node:crypto';", (u) => `crypto.${u.member}`),
  renamed: cjs('renamed', 'The function taken under another name', (u) => `const { ${u.member}: ${u.renamed} } = require('node:crypto');`, (u) => u.renamed),
  moduleRenamed: cjs('module-renamed', 'The module under another name', () => "const nodeCrypto = require('node:crypto');", (u) => `nodeCrypto.${u.member}`),
  brackets: cjs('brackets', 'The function reached with brackets', () => "const crypto = require('node:crypto');", (u) => `crypto['${u.member}']`),
  builtin: cjs('builtin', "process.getBuiltinModule('node:crypto')", () => "const crypto = process.getBuiltinModule('node:crypto');", (u) => `crypto.${u.member}`),
  esmRenamed: esm('esm-renamed', 'ES module, the function imported under another name', (u) => `import { ${u.member} as ${u.renamed} } from 'node:crypto';`, (u) => u.renamed),
  esmCreateRequire: esm(
    'esm-create-require',
    'ES module, require made with createRequire',
    () => "import { createRequire } from 'node:module';\n\nconst require = createRequire(import.meta.url);\nconst crypto = require('node:crypto');",
    (u) => `crypto.${u.member}`,
  ),
  tsNamespace: ts('ts-namespace', 'TypeScript, namespace import', () => "import * as crypto from 'node:crypto';", (u) => `crypto.${u.member}`),
};
const NODE_GRID = [
  NODE.control, NODE.noPrefix, NODE.byName, NODE.byNameLater, NODE.requireProperty, NODE.kept, NODE.inPlace, NODE.inside,
  NODE.inClass, NODE.reExported, NODE.esmDefault, NODE.esmByName, NODE.esmNamespace, NODE.esmDynamic, NODE.tsByName, NODE.tsDefault,
];
const NODE_MORE = [NODE.renamed, NODE.moduleRenamed, NODE.brackets, NODE.builtin, NODE.esmRenamed, NODE.esmCreateRequire, NODE.tsNamespace];

// ---------------------------------------------------------------------------
// The grid: for each of the 12 sets, 16 ways to reach by 16 ways to write.
// ---------------------------------------------------------------------------
function settingsOf(folder, use, formats) {
  if (formats.includes('cjs')) write(`${folder}/settings.js`, `// The name the cases of this folder read from another module.\nmodule.exports = { ${use.key}: ${quote(use.set)} };`);
  if (formats.includes('esm')) write(`${folder}/settings.mjs`, `// The name the cases of this folder read from another module.\nexport default { ${use.key}: ${quote(use.set)} };`);
  write(`${folder}/settings.json`, JSON.stringify({ [use.key]: use.set }, null, 2));
}
if (NODE_GRID.length !== 16 || VALUES.length !== 16 || SET_NAMES.length !== 12) throw new Error('the grid is not 12 by 16 by 16');
for (const set of SET_NAMES) {
  const use = keyPair(set);
  for (const access of NODE_GRID) {
    for (const value of VALUES) {
      const file = `grid/${use.folder}/${access.name}--${value.name}.${EXTENSION[access.format]}`;
      const { text, asked } = render(use, access, value);
      cases.push({ file, group: 'grid', op: 'pair', set, access: access.name, value: value.name, expect: use.expect, ...asked });
      write(file, text);
    }
  }
  grids.push({ set, folder: use.folder, title: use.title, access: NODE_GRID.map((entry) => [entry.name, entry.how]), values: VALUES.map((entry) => [entry.name, entry.how]) });
  settingsOf(`grid/${use.folder}`, use, ['cjs', 'esm']);
  write(`grid/${use.folder}/lib/crypto.js`, "// The project's own door to the library.\nmodule.exports = require('node:crypto');");
}
if (cases.length !== 3072) throw new Error(`the grid has ${cases.length} cases, not 3072`);

// ---------------------------------------------------------------------------
// More ways, one at a time, for each set. The name is written in the call unless
// the row says otherwise. Three rows sign: the set of the signature is the set of
// the key the file makes, in the same file.
// ---------------------------------------------------------------------------
const MORE_ROWS = NODE_MORE.map((access) => [access.name, access.how]);
const moreCase = (set, row, op, text, extension = 'js', extra = {}) => {
  const file = `more/${set}--${row}.${extension}`;
  cases.push({ file, group: 'more', op, set, row, expect: expectOf(set), ...extra });
  write(file, text);
};
const plain = (lines) => [...lines, '', 'module.exports = { run };'].join('\n');
const MORE_FORMS = [
  ['callback', 'The asynchronous call, with a callback: crypto.generateKeyPair(name, callback)', 'pair', (set) => plain([
    "const crypto = require('node:crypto');", '', '// Make an SLH-DSA key pair. The asynchronous call, with a callback.', 'function run() {', '  return new Promise((resolve, reject) => {',
    `    crypto.generateKeyPair(${quote(set)}, (error, publicKey, privateKey) => {`, '      if (error) reject(error);', '      else resolve({ publicKey, privateKey });', '    });', '  });', '}',
  ])],
  ['promisified', 'The asynchronous call, promisified', 'pair', (set) => plain([
    "const crypto = require('node:crypto');", "const { promisify } = require('node:util');", '', 'const generateKeyPair = promisify(crypto.generateKeyPair);', '',
    '// Make an SLH-DSA key pair. The asynchronous call, promisified.', 'function run() {', `  return generateKeyPair(${quote(set)});`, '}',
  ])],
  ['three-parts', 'The name built from its three parts: hash, level and profile', 'pair', (set) => plain([
    "const crypto = require('node:crypto');", '', '// Make an SLH-DSA key pair. The name built from its parts.',
    `const HASH = ${quote(SETS[set].hash.toLowerCase())};`, `const LEVEL = ${SETS[set].level};`, `const PROFILE = ${quote(SETS[set].profile)};`, '',
    'function run() {', '  return crypto.generateKeyPairSync(`slh-dsa-${HASH}-${LEVEL}${PROFILE}`);', '}',
  ])],
  ['sign', 'Make a pair and sign with it: crypto.sign(null, data, privateKey)', 'pair-sign', (set) => plain([
    "const crypto = require('node:crypto');", '', '// Make an SLH-DSA key pair and sign a release with it.',
    'function run({ data }) {', `  const { publicKey, privateKey } = crypto.generateKeyPairSync(${quote(set)});`, '  return { publicKey, privateKey, signature: crypto.sign(null, data, privateKey) };', '}',
  ])],
  ['sign-context', 'Make a pair and sign with a context string, as FIPS 205 allows', 'pair-sign', (set) => plain([
    "const crypto = require('node:crypto');", '', '// Make an SLH-DSA key pair and sign a release with a context string.',
    'function run({ data }) {', `  const { publicKey, privateKey } = crypto.generateKeyPairSync(${quote(set)});`,
    "  return { publicKey, privateKey, context: 'release', signature: crypto.sign(null, data, { key: privateKey, context: Buffer.from('release') }) };", '}',
  ])],
  ['sign-object', 'Make a pair and sign with createSign: the one-shot API is not the only way', 'pair-sign-object', (set) => plain([
    "const crypto = require('node:crypto');", '', '// Make an SLH-DSA key pair; sign with the key object of the pair, read back from PEM.',
    'function run({ data }) {', `  const pair = crypto.generateKeyPairSync(${quote(set)}, { publicKeyEncoding: { type: 'spki', format: 'pem' }, privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });`,
    '  const privateKey = crypto.createPrivateKey(pair.privateKey);', '  const publicKey = crypto.createPublicKey(pair.publicKey);',
    '  return { publicKey, privateKey, signature: crypto.sign(undefined, data, privateKey) };', '}',
  ])],
];
for (const set of SET_NAMES) {
  const use = keyPair(set);
  for (const access of NODE_MORE) moreCase(set, access.name, 'pair', render(use, access, LITERAL).text, EXTENSION[access.format]);
  for (const [row, , op, lines] of MORE_FORMS) moreCase(set, row, op, lines(set));
}
MORE_ROWS.push(...MORE_FORMS.map(([row, how]) => [row, how]));
tables.push({ group: 'more', title: 'More ways, one at a time: what did not fit the 16 of the grid', columns: SET_NAMES.map((set) => [set, SETS[set].standard]), rows: MORE_ROWS });

// ---------------------------------------------------------------------------
// The set is not in the code: it comes with a key the caller passes. Ours is
// SLH-DSA-SHA2-128s, which the ABIN does not accept.
// ---------------------------------------------------------------------------
const UNWRITTEN = [
  ['u01', 'sign--key-from-caller', 'sign-caller', 'crypto.sign with a private key the caller passes. Ours is SLH-DSA-SHA2-128s', [
    "const crypto = require('node:crypto');", '', '// Signs with whatever key arrives. The parameter set comes with the key.',
    'function run({ data, slhPrivateKey }) {', '  return crypto.sign(null, data, slhPrivateKey);', '}',
  ]],
  ['u02', 'verify--key-from-caller', 'verify-caller', 'crypto.verify with a public key the caller passes. Ours is SLH-DSA-SHA2-128s', [
    "const crypto = require('node:crypto');", '', '// Checks a signature with whatever key arrives.',
    'function run({ data, slhPublicKey, slhSignature }) {', '  return crypto.verify(null, data, slhPublicKey, slhSignature);', '}',
  ]],
  ['u03', 'sign--pem-from-caller', 'sign-pem', 'A private key read from a PEM the caller passes, then sign. Ours is SLH-DSA-SHA2-128s', [
    "const crypto = require('node:crypto');", '', '// Reads a key from PEM text and signs with it.',
    'function run({ data, slhPrivatePem }) {', '  const key = crypto.createPrivateKey(slhPrivatePem);', '  return crypto.sign(null, data, key);', '}',
  ]],
];
for (const [row, name, op, how, lines] of UNWRITTEN) {
  const file = `unwritten/${row}-${name}.js`;
  cases.push({ file, group: 'unwritten', op, row, how, set: 'slh-dsa-sha2-128s', expect: { ...expectOf('slh-dsa-sha2-128s'), written: false } });
  write(file, plain(lines));
}

// ---------------------------------------------------------------------------
// Code that names a set and does not use it. A CBOM should list for each file the
// sets in `runs`, and no other.
// ---------------------------------------------------------------------------
const CRYPTO = "const crypto = require('node:crypto');";
const NEGATIVES = [
  ['n01', 'comment', 'The name is in a comment. The code only hashes', [], [
    CRYPTO, '', '// Fingerprint of a release. The slh-dsa-sha2-128s signing key of the old installer was retired in 2026.',
    'function run({ data }) {', "  return crypto.createHash('sha256').update(data).digest('hex');", '}',
  ]],
  ['n02', 'message', 'The name is in the text of an error. No key is made', [], [
    '// Refuses a request that asks for the lowest category.', "const MESSAGE = 'slh-dsa-sha2-128s keys are no longer accepted';", '',
    'function run() {', '  return new Error(MESSAGE).message;', '}',
  ]],
  ['n03', 'refused-list', 'The four sets of category 1 are in a list of what the code refuses. The key it makes is SLH-DSA-SHA2-256s', ['slh-dsa-sha2-256s'], [
    CRYPTO, '', '// The sets of category 1 are the ones this service stopped making.', "const REFUSED = ['slh-dsa-sha2-128s', 'slh-dsa-sha2-128f', 'slh-dsa-shake-128s', 'slh-dsa-shake-128f'];", '',
    'function run({ requested }) {', "  if (REFUSED.includes(requested)) throw new Error('refused');", "  return crypto.generateKeyPairSync('slh-dsa-sha2-256s');", '}',
  ]],
  ['n04', 'refused-by-pattern', 'The sets of category 1 are in a pattern of what the code refuses. The key it makes is SLH-DSA-SHAKE-192f', ['slh-dsa-shake-192f'], [
    CRYPTO, '', '// The sets of category 1, as a pattern.', 'const LOW = /^slh-dsa-(sha2|shake)-128[sf]$/;', '',
    'function run({ requested }) {', "  if (LOW.test(requested)) throw new Error('refused');", "  return crypto.generateKeyPairSync('slh-dsa-shake-192f');", '}',
  ]],
  ['n05', 'labels', 'The twelve names are keys of a table of labels for a screen', [], [
    '// What the settings screen shows for each name.', `const LABELS = { ${SET_NAMES.map((set) => `'${set}': 'category ${SETS[set].category}'`).join(', ')} };`, '',
    'function run() {', '  return Object.keys(LABELS).map((name) => `${name}: ${LABELS[name]}`);', '}',
  ]],
  ['n06', 'code-in-a-string', 'A call with a set of category 1 is inside a string: an example shown to users', [], [
    '// The text of a migration guide. The code below is shown, never run.', "const BEFORE = \"crypto.generateKeyPairSync('slh-dsa-sha2-128f')\";", '',
    'function run() {', '  return `Replace this call: ${BEFORE}`;', '}',
  ]],
  ['n07', 'own-function', 'A function of the project has the name of the API. No library is imported', [], [
    '// Names the folder where the keys of a kind are kept. It makes no key.', 'function generateKeyPairSync(type) {', '  return `keys/${type}`;', '}', '',
    'function run() {', "  return generateKeyPairSync('slh-dsa-shake-128s');", '}',
  ]],
  ['n08', 'sha256-only', 'The code hashes with SHA-256. The file names SLH-DSA-SHA2 only in a string it never uses as a key', [], [
    CRYPTO, '', "const FUTURE = 'slh-dsa-sha2-192s';", '',
    'function run({ data }) {', "  return { planned: FUTURE, digest: crypto.createHash('sha256').update(data).digest('hex') };", '}',
  ]],
  ['n09', 'sphincs-comment', 'An Ed25519 key pair. SPHINCS+ is only in a comment', [], [
    CRYPTO, '', '// SPHINCS+ (sphincs-sha2-128s-simple) comes with the next release. Today the key is Ed25519.',
    'function run() {', "  return crypto.generateKeyPairSync('ed25519');", '}',
  ]],
  ['n10', 'refused-key', 'A signature is checked with a key the caller passes, after keys of category 1 are refused. Ours is SLH-DSA-SHA2-128s, so the call throws: the file uses no set', [], [
    CRYPTO, '', '// Refuses a key of category 1 before checking the signature.',
    'function run({ data, slhPublicKey, slhSignature }) {', "  if (/-128[sf]$/.test(slhPublicKey.asymmetricKeyType)) return 'refused';", '  return crypto.verify(null, data, slhPublicKey, slhSignature);', '}',
  ]],
  ['n11', 'category-switch', 'The names are the cases of a switch that gives the category for a report. No library is imported', [], [
    '// The NIST category of the type of a key, for a report. It makes no key.', 'function category(type) {', '  switch (type) {',
    ...SET_NAMES.flatMap((set) => [`    case '${set}':`, `      return ${SETS[set].category};`]), '    default:', '      return 0;', '  }', '}', '',
    'function run({ requested }) {', '  return category(requested);', '}',
  ]],
  ['n12', 'old-name-beside-a-call', 'A set of category 1 sits in a variable, for a sentence, beside a call that makes SLH-DSA-SHAKE-256f', ['slh-dsa-shake-256f'], [
    CRYPTO, '', '// What this service made before. Kept for a sentence in the answer.', "const previous = 'slh-dsa-shake-128f';", '',
    'function run() {', "  return { keys: crypto.generateKeyPairSync('slh-dsa-shake-256f'), note: `keys were ${previous} until 2026` };", '}',
  ]],
];
for (const [row, name, how, runs, lines] of NEGATIVES) {
  const file = `negative/${row}-${name}.js`;
  cases.push({ file, group: 'negative', op: row, row, how, expect: { negative: true, runs } });
  write(file, plain(lines));
}

// ---------------------------------------------------------------------------
// Java with Bouncy Castle 1.87: seven ways for each set. Each file is a program
// that makes a pair, signs, verifies, and prints the public key (as a
// SubjectPublicKeyInfo) and the size of the signature, for the oracle. The files
// sit in a Maven project, so that a SonarQube scan can read them too.
// The pre-hash ways (HashSLH-DSA) use the digest RFC 9909 pairs with the set.
// The last way is SPHINCS+ of round 3, kept by Bouncy Castle under pqc.legacy:
// not FIPS 205, with object identifiers of Bouncy Castle's own arc.
// ---------------------------------------------------------------------------
const javaId = (set) => set.replace('slh-dsa-', '').replace(/-/g, '_'); // sha2_128s
const javaClass = (way, set) => `${way}_${javaId(set).replace(/^(sha2|shake)_/, (m, h) => `${h.toUpperCase()}_`)}`;
const JAVA_HEAD = (imports) => ['package lab;', '', 'import java.security.SecureRandom;', 'import java.util.Base64;', ...imports, ''];
const JAVA_PRINT = '        System.out.println("{\\"spki\\":\\"" + Base64.getEncoder().encodeToString(spki) + "\\",\\"signature\\":" + signature.length + ",\\"verified\\":" + verified + "}");';
const JCA_IMPORTS = ['import java.security.KeyPair;', 'import java.security.KeyPairGenerator;', 'import java.security.Security;', 'import java.security.Signature;', 'import org.bouncycastle.jce.provider.BouncyCastleProvider;'];
const jca = (generator, init, signer) => [
  '        Security.addProvider(new BouncyCastleProvider());',
  `        KeyPairGenerator generator = KeyPairGenerator.getInstance(${generator}, "BC");`,
  ...(init ? [`        generator.initialize(${init}, new SecureRandom());`] : []),
  '        KeyPair pair = generator.generateKeyPair();',
  `        Signature signer = Signature.getInstance(${signer}, "BC");`,
  '        signer.initSign(pair.getPrivate());', '        signer.update(DATA);', '        byte[] signature = signer.sign();',
  `        Signature verifier = Signature.getInstance(${signer}, "BC");`,
  '        verifier.initVerify(pair.getPublic());', '        verifier.update(DATA);', '        boolean verified = verifier.verify(signature);',
  '        byte[] spki = pair.getPublic().getEncoded();',
];
const JAVA_WAYS = [
  ['Jca', 'JCA: KeyPairGenerator "SLH-DSA" with the SLHDSAParameterSpec constant of the set', 'slh-dsa', (set) => ({
    imports: [...JCA_IMPORTS, 'import org.bouncycastle.jcajce.spec.SLHDSAParameterSpec;'],
    body: jca('"SLH-DSA"', `SLHDSAParameterSpec.slh_dsa_${javaId(set)}`, '"SLH-DSA"'),
  })],
  ['JcaName', 'JCA: the set named in the algorithm string, KeyPairGenerator and Signature', 'slh-dsa', (set) => ({
    imports: JCA_IMPORTS,
    pre: [`    private static final String ALGORITHM = "${SETS[set].standard.toUpperCase()}";`],
    body: jca('ALGORITHM', null, 'ALGORITHM'),
  })],
  ['JcaFromName', 'JCA: the spec looked up by the name of the set, SLHDSAParameterSpec.fromName', 'slh-dsa', (set) => ({
    imports: [...JCA_IMPORTS, 'import org.bouncycastle.jcajce.spec.SLHDSAParameterSpec;'],
    pre: [`    private static final String SET = "${SETS[set].standard}";`],
    body: jca('"SLH-DSA"', 'SLHDSAParameterSpec.fromName(SET)', '"SLH-DSA"'),
  })],
  ['Light', 'Lightweight API: SLHDSAKeyPairGenerator and SLHDSASigner', 'slh-dsa', (set) => ({
    imports: ['import org.bouncycastle.crypto.AsymmetricCipherKeyPair;', 'import org.bouncycastle.crypto.generators.SLHDSAKeyPairGenerator;', 'import org.bouncycastle.crypto.params.SLHDSAKeyGenerationParameters;', 'import org.bouncycastle.crypto.params.SLHDSAParameters;', 'import org.bouncycastle.crypto.signers.SLHDSASigner;', 'import org.bouncycastle.crypto.util.SubjectPublicKeyInfoFactory;'],
    body: [
      '        SLHDSAKeyPairGenerator generator = new SLHDSAKeyPairGenerator();',
      `        generator.init(new SLHDSAKeyGenerationParameters(new SecureRandom(), SLHDSAParameters.${javaId(set)}));`,
      '        AsymmetricCipherKeyPair pair = generator.generateKeyPair();',
      '        SLHDSASigner signer = new SLHDSASigner();', '        signer.init(true, pair.getPrivate());', '        byte[] signature = signer.generateSignature(DATA);',
      '        SLHDSASigner verifier = new SLHDSASigner();', '        verifier.init(false, pair.getPublic());', '        boolean verified = verifier.verifySignature(DATA, signature);',
      '        byte[] spki = SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(pair.getPublic()).getEncoded();',
    ],
  })],
  ['LightHash', 'Lightweight API, pre-hash: HashSLHDSASigner with the parameters of the set with its digest', 'hash-slh-dsa', (set) => ({
    imports: ['import org.bouncycastle.crypto.AsymmetricCipherKeyPair;', 'import org.bouncycastle.crypto.generators.SLHDSAKeyPairGenerator;', 'import org.bouncycastle.crypto.params.SLHDSAKeyGenerationParameters;', 'import org.bouncycastle.crypto.params.SLHDSAParameters;', 'import org.bouncycastle.crypto.signers.HashSLHDSASigner;', 'import org.bouncycastle.crypto.util.SubjectPublicKeyInfoFactory;'],
    body: [
      '        SLHDSAKeyPairGenerator generator = new SLHDSAKeyPairGenerator();',
      `        generator.init(new SLHDSAKeyGenerationParameters(new SecureRandom(), SLHDSAParameters.${javaId(set)}_with_${SETS[set].prehashDigest}));`,
      '        AsymmetricCipherKeyPair pair = generator.generateKeyPair();',
      '        HashSLHDSASigner signer = new HashSLHDSASigner();', '        signer.init(true, pair.getPrivate());', '        signer.update(DATA, 0, DATA.length);', '        byte[] signature = signer.generateSignature();',
      '        HashSLHDSASigner verifier = new HashSLHDSASigner();', '        verifier.init(false, pair.getPublic());', '        verifier.update(DATA, 0, DATA.length);', '        boolean verified = verifier.verifySignature(signature);',
      '        byte[] spki = SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(pair.getPublic()).getEncoded();',
    ],
  })],
  ['JcaHash', 'JCA, pre-hash: KeyPairGenerator and Signature "HASH-SLH-DSA" with the spec of the set with its digest', 'hash-slh-dsa', (set) => ({
    imports: [...JCA_IMPORTS, 'import org.bouncycastle.jcajce.spec.SLHDSAParameterSpec;'],
    body: jca('"HASH-SLH-DSA"', `SLHDSAParameterSpec.slh_dsa_${javaId(set)}_with_${SETS[set].prehashDigest}`, '"HASH-SLH-DSA"'),
  })],
  ['LegacySphincs', 'Round-3 SPHINCS+ of pqc.legacy: SPHINCSPlusKeyPairGenerator and SPHINCSPlusSigner. Not FIPS 205', 'sphincs', (set) => ({
    imports: ['import org.bouncycastle.crypto.AsymmetricCipherKeyPair;', 'import org.bouncycastle.pqc.crypto.util.SubjectPublicKeyInfoFactory;', 'import org.bouncycastle.pqc.legacy.sphincsplus.SPHINCSPlusKeyGenerationParameters;', 'import org.bouncycastle.pqc.legacy.sphincsplus.SPHINCSPlusKeyPairGenerator;', 'import org.bouncycastle.pqc.legacy.sphincsplus.SPHINCSPlusParameters;', 'import org.bouncycastle.pqc.legacy.sphincsplus.SPHINCSPlusSigner;'],
    body: [
      '        SPHINCSPlusKeyPairGenerator generator = new SPHINCSPlusKeyPairGenerator();',
      `        generator.init(new SPHINCSPlusKeyGenerationParameters(new SecureRandom(), SPHINCSPlusParameters.${javaId(set)}));`,
      '        AsymmetricCipherKeyPair pair = generator.generateKeyPair();',
      '        SPHINCSPlusSigner signer = new SPHINCSPlusSigner();', '        signer.init(true, pair.getPrivate());', '        byte[] signature = signer.generateSignature(DATA);',
      '        SPHINCSPlusSigner verifier = new SPHINCSPlusSigner();', '        verifier.init(false, pair.getPublic());', '        boolean verified = verifier.verifySignature(DATA, signature);',
      '        byte[] spki = SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(pair.getPublic()).getEncoded();',
    ],
  })],
];
for (const set of SET_NAMES) {
  for (const [way, , variant, make] of JAVA_WAYS) {
    const name = javaClass(way, set);
    const { imports, pre = [], body } = make(set);
    const file = `java/src/main/java/lab/${name}.java`;
    const text = [
      ...JAVA_HEAD(imports.sort()), `public final class ${name} {`, '    private static final byte[] DATA = "a release to sign".getBytes();', ...pre, '',
      '    public static void main(String[] args) throws Exception {', ...body, JAVA_PRINT, '    }', '}',
    ].join('\n');
    cases.push({ file, group: 'java', op: 'java', set, row: way, variant, expect: { ...expectOf(set), variant } });
    write(file, text);
  }
}
write('java/pom.xml', `<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>io.appseclab.notes</groupId>
  <artifactId>notes-028-slh-dsa</artifactId>
  <version>1.0.0</version>
  <properties>
    <maven.compiler.release>21</maven.compiler.release>
    <project.build.sourceEncoding>UTF-8</project.build.sourceEncoding>
  </properties>
  <dependencies>
    <dependency>
      <groupId>org.bouncycastle</groupId>
      <artifactId>bcprov-jdk18on</artifactId>
      <version>1.87</version>
    </dependency>
  </dependencies>
</project>`);
tables.push({ group: 'java', title: 'Java, Bouncy Castle 1.87: seven ways', columns: SET_NAMES.map((set) => [set, SETS[set].standard]), rows: JAVA_WAYS.map(([way, how]) => [way, how]) });

// ---------------------------------------------------------------------------
// Go with CIRCL (github.com/cloudflare/circl/sign/slhdsa): five ways for each set.
// Each is a program of its own under go/cmd/. It prints the name of the set the
// library gives the key, the public key and the size of the signature, and whether
// the signature also verifies as pure SLH-DSA over the message (it must not, for pre-hash).
// ---------------------------------------------------------------------------
const goId = (set) => `${SETS[set].hash}_${SETS[set].level}${SETS[set].profile}`; // SHA2_128s
const GO_PRINT = [
  '\tpk, _ := pub.MarshalBinary()',
  '\tpure := slhdsa.Verify(&pub, slhdsa.NewMessage(data), sig, nil)',
  '\tout, _ := json.Marshal(map[string]any{"name": pub.ID.String(), "public": base64.StdEncoding.EncodeToString(pk), "signature": len(sig), "verified": ok, "pureVerifies": pure})',
  '\tfmt.Println(string(out))',
];
const GO_PREHASH = { sha256: 'crypto.SHA256', sha512: 'crypto.SHA512', shake128: 'xof.SHAKE128', shake256: 'xof.SHAKE256' };
const GO_WAYS = [
  ['constant', 'The set as a constant of the package: slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_128s)', 'slh-dsa', (set) => ({
    pre: [], id: `slhdsa.${goId(set)}`,
  })],
  ['by-name', 'The set looked up by its name: slhdsa.IDByName("SLH-DSA-SHA2-128s")', 'slh-dsa', (set) => ({
    pre: [`\tid, err := slhdsa.IDByName("${SETS[set].standard}")`, '\tif err != nil {', '\t\tpanic(err)', '\t}'], id: 'id',
  })],
  ['variable', 'The set in a variable of the package', 'slh-dsa', (set) => ({
    top: [`var signatureSet = slhdsa.${goId(set)}`], pre: [], id: 'signatureSet',
  })],
  ['deterministic', 'Signed with SignDeterministic, the set as a constant', 'slh-dsa', (set) => ({
    pre: [], id: `slhdsa.${goId(set)}`, deterministic: true,
  })],
  ['prehash', 'Pre-hash (HashSLH-DSA): the message hashed first with the digest RFC 9909 pairs with the set', 'hash-slh-dsa', (set) => ({
    pre: [], id: `slhdsa.${goId(set)}`, prehash: GO_PREHASH[SETS[set].prehashDigest],
  })],
];
for (const set of SET_NAMES) {
  for (const [way, , variant, make] of GO_WAYS) {
    const { top = [], pre, id, deterministic, prehash } = make(set);
    const name = `${set.replace('slh-dsa-', '')}--${way}`;
    const file = `go/cmd/${name}/main.go`;
    const imports = ['"crypto/rand"', '"encoding/base64"', '"encoding/json"', '"fmt"', '', '"github.com/cloudflare/circl/sign/slhdsa"'];
    if (prehash?.startsWith('crypto.')) imports.unshift('"crypto"');
    if (prehash?.startsWith('xof.')) imports.push('"github.com/cloudflare/circl/xof"');
    const message = prehash
      ? ['\tph, err := slhdsa.NewPreHashWith' + (prehash.startsWith('xof.') ? 'Xof' : 'Hash') + `(${prehash})`, '\tif err != nil {', '\t\tpanic(err)', '\t}', '\t_, _ = ph.Write(data)', '\tmsg, err := ph.BuildMessage()', '\tif err != nil {', '\t\tpanic(err)', '\t}']
      : ['\tmsg := slhdsa.NewMessage(data)'];
    const text = [
      'package main', '', 'import (', ...imports.map((line) => (line ? `\t${line}` : '')), ')', '', ...(top.length ? [...top, ''] : []),
      'func main() {', '\tdata := []byte("a release to sign")', ...pre,
      `\tpub, priv, err := slhdsa.GenerateKey(rand.Reader, ${id})`, '\tif err != nil {', '\t\tpanic(err)', '\t}', ...message,
      deterministic ? '\tsig, err := slhdsa.SignDeterministic(&priv, msg, nil)' : '\tsig, err := slhdsa.SignRandomized(&priv, rand.Reader, msg, nil)',
      '\tif err != nil {', '\t\tpanic(err)', '\t}', '\tok := slhdsa.Verify(&pub, msg, sig, nil)', ...GO_PRINT, '}',
    ].join('\n');
    cases.push({ file, group: 'go', op: 'go', set, row: way, variant, binary: name, expect: { ...expectOf(set), variant } });
    write(file, text);
  }
}
tables.push({ group: 'go', title: 'Go, CIRCL v1.6.5: five ways', columns: SET_NAMES.map((set) => [set, SETS[set].standard]), rows: GO_WAYS.map(([way, how]) => [way, how]) });

// ---------------------------------------------------------------------------
// Python with liboqs-python over liboqs 0.16.0: four ways for each set. Each file
// prints the name of the mechanism, the public key and the size of the signature.
// ---------------------------------------------------------------------------
const oqsSet = (set) => `${SETS[set].hash}_${SETS[set].level}${SETS[set].profile.toUpperCase()}`; // SHA2_128S
const OQS_PREHASH = { sha256: 'SHA2_256', sha512: 'SHA2_512', shake128: 'SHAKE_128', shake256: 'SHAKE_256' };
const PY_PRINT = [
  'with oqs.Signature(MECHANISM) as signer:',
  '    public = signer.generate_keypair()',
  '    signature = signer.sign(DATA)',
  '    verified = signer.verify(DATA, signature, public)',
  '    print(json.dumps({"name": signer.details["name"], "public": base64.b64encode(public).decode(), "signature": len(signature), "verified": verified}))',
];
const PY_WAYS = [
  ['literal', 'The mechanism named in the call: oqs.Signature("SLH_DSA_PURE_SHA2_128S")', 'slh-dsa', (set) => [`MECHANISM = "SLH_DSA_PURE_${oqsSet(set)}"`]],
  ['parts', 'The name built from its parts in an f-string', 'slh-dsa', (set) => [
    `HASH = "${SETS[set].hash}"`, `LEVEL = ${SETS[set].level}`, `PROFILE = "${SETS[set].profile.toUpperCase()}"`, 'MECHANISM = f"SLH_DSA_PURE_{HASH}_{LEVEL}{PROFILE}"',
  ]],
  ['environment', 'The name from an environment variable the run does not set, with the same name as the default', 'slh-dsa', (set) => [`MECHANISM = os.environ.get("SIGNATURE_MECHANISM", "SLH_DSA_PURE_${oqsSet(set)}")`]],
  ['prehash', 'Pre-hash: the mechanism with the digest RFC 9909 pairs with the set', 'hash-slh-dsa', (set) => [`MECHANISM = "SLH_DSA_${OQS_PREHASH[SETS[set].prehashDigest]}_PREHASH_${oqsSet(set)}"`]],
];
for (const set of SET_NAMES) {
  for (const [way, , variant, make] of PY_WAYS) {
    const file = `python/${set.replace(/-/g, '_')}__${way.replace(/-/g, '_')}.py`;
    const text = ['import base64', 'import json', 'import os', '', 'import oqs', '', 'DATA = b"a release to sign"', ...make(set), '', ...PY_PRINT].join('\n');
    cases.push({ file, group: 'python', op: 'python', set, row: way, variant, expect: { ...expectOf(set), variant } });
    write(file, text);
  }
}
tables.push({ group: 'python', title: 'Python, liboqs-python 0.16.0.2 over liboqs 0.16.0: four ways', columns: SET_NAMES.map((set) => [set, SETS[set].standard]), rows: PY_WAYS.map(([way, how]) => [way, how]) });

writeFileSync(join(HERE, 'manifest.json'), `${JSON.stringify({ grids, tables, cases })}\n`);
const byGroup = {};
for (const item of cases) byGroup[item.group] = (byGroup[item.group] ?? 0) + 1;
console.log(`${cases.length} cases written: ${Object.entries(byGroup).map(([group, count]) => `${group} ${count}`).join(', ')}`);
