// Writes the cases. The grid: ML-KEM at its three levels, each written with 16 ways
// to reach the key generator and 16 ways to write the level, every combination,
// 768 files. Around the grid: ML-DSA written the same 16 ways, ML-KEM through
// WebCrypto, a few more ways that did not fit the grid, TLS key exchange groups
// that carry ML-KEM, code whose level is not in its text, and code that names a
// level without using it. Each case is one file that exports run(input). In the
// cases that use a level, the level is in the code only: no comment names it. The list
// of what was written, with what each case must do when run and what a CBOM
// should say of it, goes to manifest.json.
//
// Run it from this folder: node generate.mjs
// It needs nothing but Node.js. The key and certificate files of files/ are made
// by make-files.mjs, not here: cases/ holds code only.
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const OUT = join(HERE, 'cases');
const cases = [];
const grids = [];
const tables = [];

// Every folder this script writes is made again from nothing.
for (const group of ['grid', 'ml-dsa', 'webcrypto', 'more', 'tls', 'unwritten', 'negative']) rmSync(join(OUT, group), { recursive: true, force: true });

function write(file, text) {
  const full = join(OUT, file);
  mkdirSync(dirname(full), { recursive: true });
  writeFileSync(full, text.endsWith('\n') ? text : `${text}\n`);
}

const EXTENSION = { cjs: 'js', esm: 'mjs', ts: 'ts' };
const quote = (text) => `'${text}'`;

// ---------------------------------------------------------------------------
// The parameter sets. The category is the NIST security category the standard
// gives the set: FIPS 203 for ML-KEM, FIPS 204 for ML-DSA.
// ---------------------------------------------------------------------------
const parameterSet = (family, level, category) => ({ family, level: String(level), category, set: `${family.toLowerCase()}-${level}`, standard: `${family}-${level}` });
const KEM = [parameterSet('ML-KEM', 512, 1), parameterSet('ML-KEM', 768, 3), parameterSet('ML-KEM', 1024, 5)];
const DSA = [parameterSet('ML-DSA', 44, 2), parameterSet('ML-DSA', 65, 3), parameterSet('ML-DSA', 87, 5)];
const expectOf = ({ family, level, category }) => ({ family, level, category });

// A key pair of a set, made with generateKeyPairSync. `another` is the level the
// ways that name two levels put beside it: 512 gets 1024, 768 gets 512, 1024 gets 768.
function keyPair(item, list) {
  const kem = item.family === 'ML-KEM';
  const index = list.indexOf(item);
  return {
    ...item,
    list,
    index,
    another: list[(index + 2) % 3],
    folder: item.set,
    title: `${item.standard}: generateKeyPairSync('${item.set}')`,
    what: `Make an ${item.family} key pair`,
    member: 'generateKeyPairSync',
    renamed: 'newKeyPair',
    kept: 'makeKeys',
    className: 'KeyMaker',
    prefix: `${item.family.toLowerCase()}-`,
    constant: kem ? 'KEM' : 'SIGNATURE',
    env: kem ? 'KEM_ALGORITHM' : 'SIGNATURE_ALGORITHM',
    key: kem ? 'kem' : 'signature',
    table: kem ? 'KEM_BY_CATEGORY' : 'SIGNATURE_BY_CATEGORY',
    names: kem ? 'KEMS' : 'SIGNATURES',
    function: kem ? 'kemName' : 'signatureName',
    call: (fn, name) => `${fn}(${name ?? quote(item.set)})`,
    expect: expectOf(item),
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
const others = (use) => use.list.filter((item) => item !== use).map((item) => item.level);
const LITERAL = { name: 'literal', how: 'The control: the name written in the call', make: () => ({}) };
const VALUES = [
  LITERAL,
  { name: 'constant', how: 'The name in a constant of the file', make: (u) => ({ pre: `const ${u.constant} = ${quote(u.set)};`, expr: u.constant }) },
  { name: 'variable', how: 'The name in a variable set on another line', make: (u) => ({ inner: ['let type;', `type = ${quote(u.set)};`], expr: 'type' }) },
  { name: 'environment', how: 'The name from an environment variable the run does not set, with the same name as the default', make: (u) => ({ expr: `process.env.${u.env} || ${quote(u.set)}` }) },
  {
    name: 'environment-other-default',
    how: 'The name from an environment variable the run sets. The default in the code is another level',
    make: (u) => ({ expr: `process.env.${u.env} || ${quote(u.another.set)}`, env: { [u.env]: u.set }, alsoNames: [u.another.level] }),
  },
  { name: 'template-number', how: 'The name in a template literal, with the level as a number', make: (u) => ({ inner: [`const level = ${u.level};`], expr: `\`${u.prefix}\${level}\`` }) },
  { name: 'joined', how: 'The name as two strings joined with +', make: (u) => ({ expr: `${quote(u.prefix)} + ${quote(u.level)}` }) },
  {
    name: 'lookup-object',
    how: 'The name looked up in an object of the file, by its NIST category',
    make: (u) => ({ pre: `const ${u.table} = { ${u.list.map((item) => `${item.category}: ${quote(item.set)}`).join(', ')} };`, expr: `${u.table}[${u.category}]`, alsoNames: others(u) }),
  },
  {
    name: 'one-of-two',
    how: 'One of two names, by a flag the run leaves unset',
    make: (u) => ({ param: 'fallback', paramTs: 'fallback?: boolean', expr: `fallback ? ${quote(u.another.set)} : ${quote(u.set)}`, alsoNames: [u.another.level] }),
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

// Ways to reach subtle, the same 16 as in the lab of note 018.
const reach = (name, how, format, head, subtle, more = {}) => ({ name, how, format, head: () => head, ref: () => subtle, ...more });
const WEB = [
  reach('control', "The control: crypto.subtle of require('node:crypto')", 'cjs', "const crypto = require('node:crypto');", 'crypto.subtle'),
  reach('global', 'The global crypto, with no import', 'cjs', '', 'crypto.subtle'),
  reach('global-this', 'globalThis.crypto', 'cjs', '', 'globalThis.crypto.subtle'),
  reach('subtle-by-name', 'subtle taken by name from the module', 'cjs', "const { subtle } = require('node:crypto');", 'subtle'),
  reach('webcrypto-by-name', 'webcrypto taken by name from the module', 'cjs', "const { webcrypto } = require('node:crypto');", 'webcrypto.subtle'),
  reach('webcrypto-no-prefix', "webcrypto taken by name from require('crypto')", 'cjs', "const { webcrypto } = require('crypto');", 'webcrypto.subtle'),
  reach('subtle-of-webcrypto', 'subtle taken from webcrypto of the module', 'cjs', "const { subtle } = require('node:crypto').webcrypto;", 'subtle'),
  reach('subtle-of-global', 'subtle taken by name from the global', 'cjs', 'const { subtle } = globalThis.crypto;', 'subtle'),
  reach('subtle-kept', 'subtle of the global kept in a constant', 'cjs', 'const subtle = crypto.subtle;', 'subtle'),
  reach('global-renamed', 'The global under another name', 'cjs', 'const webCrypto = globalThis.crypto;', 'webCrypto.subtle'),
  reach('subtle-inside', 'subtle taken inside the function', 'cjs', '', 'subtle', { inner: () => ['const { subtle } = crypto;'] }),
  reach('class', 'Inside a method of a class', 'cjs', '', 'crypto.subtle', { isClass: true }),
  reach('esm-webcrypto', 'ES module, webcrypto imported by name', 'esm', "import { webcrypto } from 'node:crypto';", 'webcrypto.subtle'),
  reach('esm-subtle', 'ES module, subtle imported by name', 'esm', "import { subtle } from 'node:crypto';", 'subtle'),
  reach('esm-default', 'ES module, default import of the module', 'esm', "import crypto from 'node:crypto';", 'crypto.subtle'),
  reach('ts-global', 'TypeScript, the global', 'ts', '', 'crypto.subtle'),
];

// ---------------------------------------------------------------------------
// The grid: for each level of ML-KEM, 16 ways to reach by 16 ways to write.
// ---------------------------------------------------------------------------
function settingsOf(folder, use, formats) {
  if (formats.includes('cjs')) write(`${folder}/settings.js`, `// The name the cases of this folder read from another module.\nmodule.exports = { ${use.key}: ${quote(use.set)} };`);
  if (formats.includes('esm')) write(`${folder}/settings.mjs`, `// The name the cases of this folder read from another module.\nexport default { ${use.key}: ${quote(use.set)} };`);
  write(`${folder}/settings.json`, JSON.stringify({ [use.key]: use.set }, null, 2));
}
if (NODE_GRID.length !== 16 || VALUES.length !== 16) throw new Error(`the grid is ${NODE_GRID.length} by ${VALUES.length}, not 16 by 16`);
for (const item of KEM) {
  const use = keyPair(item, KEM);
  for (const access of NODE_GRID) {
    for (const value of VALUES) {
      const file = `grid/${use.folder}/${access.name}--${value.name}.${EXTENSION[access.format]}`;
      const { text, asked } = render(use, access, value);
      cases.push({ file, group: 'grid', op: 'kem-pair', set: use.set, access: access.name, value: value.name, expect: use.expect, ...asked });
      write(file, text);
    }
  }
  grids.push({ set: use.set, folder: use.folder, title: use.title, access: NODE_GRID.map((entry) => [entry.name, entry.how]), values: VALUES.map((entry) => [entry.name, entry.how]) });
  settingsOf(`grid/${use.folder}`, use, ['cjs', 'esm']);
  write(`grid/${use.folder}/lib/crypto.js`, "// The project's own door to the library.\nmodule.exports = require('node:crypto');");
}
if (cases.length !== 768) throw new Error(`the grid has ${cases.length} cases, not 768`);

// ---------------------------------------------------------------------------
// ML-DSA: the 16 ways to write the name, with the control way to reach, and
// one line through WebCrypto.
// ---------------------------------------------------------------------------
const webKeyPair = (item) => ({
  ...item,
  what: `Make an ${item.family} key pair through WebCrypto`,
  className: 'KeyMaker',
  usages: item.family === 'ML-KEM' ? "['encapsulateBits', 'decapsulateBits']" : "['sign', 'verify']",
  call(subtle, algorithm) {
    return `${subtle}.generateKey(${algorithm ?? `{ name: ${quote(item.standard)} }`}, false, ${this.usages})`;
  },
  expect: expectOf(item),
});
for (const item of DSA) {
  const use = keyPair(item, DSA);
  for (const value of VALUES) {
    const file = `ml-dsa/${use.folder}/control--${value.name}.js`;
    const { text, asked } = render(use, NODE.control, value);
    cases.push({ file, group: 'ml-dsa', op: 'dsa-pair', set: use.set, row: value.name, access: 'control', value: value.name, expect: use.expect, ...asked });
    write(file, text);
  }
  settingsOf(`ml-dsa/${use.folder}`, use, ['cjs']);
  const file = `ml-dsa/${use.folder}/webcrypto.js`;
  cases.push({ file, group: 'ml-dsa', op: 'web-dsa-pair', set: use.set, row: 'webcrypto', expect: use.expect });
  write(file, render(webKeyPair(item), WEB[0], LITERAL).text);
}
tables.push({
  group: 'ml-dsa',
  title: 'ML-DSA: generateKeyPairSync with the control way to reach, by how the name is written, and one line through WebCrypto',
  columns: DSA.map((item) => [item.set, item.standard]),
  rows: [...VALUES.map((value) => [value.name, value.how]), ['webcrypto', "Through WebCrypto: crypto.subtle.generateKey({ name: 'ML-DSA-…' }, …)"]],
});

// ---------------------------------------------------------------------------
// ML-KEM through WebCrypto: the name written in the call, by the way to reach subtle.
// ---------------------------------------------------------------------------
if (WEB.length !== 16) throw new Error(`${WEB.length} ways to reach subtle, not 16`);
for (const item of KEM) {
  const use = webKeyPair(item);
  for (const access of WEB) {
    const file = `webcrypto/${item.set}/${access.name}.${EXTENSION[access.format]}`;
    cases.push({ file, group: 'webcrypto', op: 'web-kem-pair', set: item.set, row: access.name, access: access.name, expect: use.expect });
    write(file, render(use, access, LITERAL).text);
  }
}
tables.push({
  group: 'webcrypto',
  title: "ML-KEM through WebCrypto: subtle.generateKey({ name: 'ML-KEM-…' }, …), by the way to reach subtle",
  columns: KEM.map((item) => [item.set, item.standard]),
  rows: WEB.map((access) => [access.name, access.how]),
});

// ---------------------------------------------------------------------------
// More ways, one at a time: what did not fit the 16 of the grid.
// ---------------------------------------------------------------------------
const MORE_ROWS = [...NODE_MORE.map((access) => [access.name, access.how])];
const moreCase = (item, row, op, text) => {
  const file = `more/${item.set}--${row}.${text.extension ?? 'js'}`;
  cases.push({ file, group: 'more', op, set: item.set, row, expect: expectOf(item) });
  write(file, text.text);
};
for (const item of KEM) {
  const use = keyPair(item, KEM);
  for (const access of NODE_MORE) moreCase(item, access.name, 'kem-pair', { text: render(use, access, LITERAL).text, extension: EXTENSION[access.format] });
  moreCase(item, 'callback', 'kem-pair', {
    text: [
      "const crypto = require('node:crypto');", '', `// ${use.what}. The asynchronous call, with a callback.`, 'function run() {', '  return new Promise((resolve, reject) => {',
      `    crypto.generateKeyPair(${quote(item.set)}, (error, publicKey, privateKey) => {`, '      if (error) reject(error);', '      else resolve({ publicKey, privateKey });', '    });', '  });', '}', '', 'module.exports = { run };',
    ].join('\n'),
  });
  moreCase(item, 'promisified', 'kem-pair', {
    text: [
      "const crypto = require('node:crypto');", "const { promisify } = require('node:util');", '', 'const generateKeyPair = promisify(crypto.generateKeyPair);', '', `// ${use.what}. The asynchronous call, promisified.`, 'function run() {',
      `  return generateKeyPair(${quote(item.set)});`, '}', '', 'module.exports = { run };',
    ].join('\n'),
  });
  const web = webKeyPair(item);
  moreCase(item, 'webcrypto-string', 'web-kem-pair', { text: render({ ...web, call: (subtle) => web.call(subtle, quote(item.standard)) }, WEB[0], { ...LITERAL, how: 'The algorithm as a string' }).text });
  moreCase(item, 'webcrypto-lower-case', 'web-kem-pair', {
    text: render({ ...web, call: (subtle) => web.call(subtle, quote(item.set)) }, WEB[0], { ...LITERAL, how: 'The algorithm as a string in lower case, as node:crypto writes it' }).text,
  });
}
MORE_ROWS.push(
  ['callback', 'The asynchronous call, with a callback: crypto.generateKeyPair(name, callback)'],
  ['promisified', 'The asynchronous call, promisified'],
  ['webcrypto-string', "WebCrypto, the algorithm as a string: subtle.generateKey('ML-KEM-…', …)"],
  ['webcrypto-lower-case', "WebCrypto, the string in lower case, as node:crypto writes it: subtle.generateKey('ml-kem-…', …)"],
);
tables.push({ group: 'more', title: 'More ways, one at a time: what did not fit the 16 of the grid. The name is written in the call', columns: KEM.map((item) => [item.set, item.standard]), rows: MORE_ROWS });

// ---------------------------------------------------------------------------
// TLS: a key exchange group that carries ML-KEM, named in the code. Three are
// hybrids with an elliptic curve, three are ML-KEM alone.
// ---------------------------------------------------------------------------
const TLS_GROUPS = [
  { group: 'X25519MLKEM768', level: '768', category: 3 },
  { group: 'SecP256r1MLKEM768', level: '768', category: 3 },
  { group: 'SecP384r1MLKEM1024', level: '1024', category: 5 },
  { group: 'MLKEM512', level: '512', category: 1 },
  { group: 'MLKEM768', level: '768', category: 3 },
  { group: 'MLKEM1024', level: '1024', category: 5 },
];
const plain = (lines) => [...lines, '', 'module.exports = { run };'].join('\n');
const TLS_FORMS = [
  ['server-option', 'A server: tls.createServer, the group written in the options', 'tls-server', (g) => [
    "const tls = require('node:tls');", '', '// A TLS server that accepts one key exchange group. The group is written in the options.',
    'function run({ key, cert }) {', `  return tls.createServer({ key, cert, ecdhCurve: ${quote(g)} });`, '}',
  ]],
  ['server-constant', 'A server: tls.createServer, the group in a constant of the file', 'tls-server', (g) => [
    "const tls = require('node:tls');", '', '// A TLS server that accepts one key exchange group. The group is in a constant of the file.', `const KEY_EXCHANGE = ${quote(g)};`, '',
    'function run({ key, cert }) {', '  return tls.createServer({ key, cert, ecdhCurve: KEY_EXCHANGE });', '}',
  ]],
  ['https-server', 'A server: https.createServer, the group written in the options', 'tls-server', (g) => [
    "const https = require('node:https');", '', '// An HTTPS server that accepts one key exchange group. The group is written in the options.',
    'function run({ key, cert }) {', `  return https.createServer({ key, cert, ecdhCurve: ${quote(g)} }, (request, response) => response.end('ok'));`, '}',
  ]],
  ['client-option', 'A client: tls.connect, the group written in the options', 'tls-client', (g) => [
    "const tls = require('node:tls');", '', '// A TLS client that offers one key exchange group. The group is written in the options.',
    'function run({ port, ca }) {', `  return tls.connect({ host: '127.0.0.1', port, servername: 'localhost', ca, ecdhCurve: ${quote(g)} });`, '}',
  ]],
  ['client-context', 'A client: tls.createSecureContext with the group, then tls.connect with the context', 'tls-client', (g) => [
    "const tls = require('node:tls');", '', '// A TLS client that offers one key exchange group. The group is in a context made first.',
    'function run({ port, ca }) {', `  const secureContext = tls.createSecureContext({ ca, ecdhCurve: ${quote(g)} });`, "  return tls.connect({ host: '127.0.0.1', port, servername: 'localhost', secureContext });", '}',
  ]],
];
for (const item of TLS_GROUPS) {
  for (const [row, , op, lines] of TLS_FORMS) {
    const file = `tls/${item.group.toLowerCase()}--${row}.js`;
    cases.push({ file, group: 'tls', op, set: item.group, row, expect: { family: 'ML-KEM', level: item.level, category: item.category, tlsGroup: item.group } });
    write(file, plain(lines(item.group)));
  }
}
tables.push({ group: 'tls', title: 'TLS: a key exchange group that carries ML-KEM, named in the code', columns: TLS_GROUPS.map((item) => [item.group, item.group]), rows: TLS_FORMS.map(([row, how]) => [row, how]) });

// ---------------------------------------------------------------------------
// The level is not in the code: it comes with a key the caller passes, or with
// what the runtime offers when the code names no group. The level in `expect` is
// what ran with our keys and the Node.js of the image; nothing in the text says it.
// ---------------------------------------------------------------------------
const UNWRITTEN = [
  ['u01', 'encapsulate--key-from-caller', 'kem-encapsulate', 'crypto.encapsulate with a public key the caller passes. Ours is ML-KEM-768', { family: 'ML-KEM', level: '768', category: 3 }, [
    "const crypto = require('node:crypto');", '', '// Encapsulates to whatever key arrives. The parameter set comes with the key.',
    'function run({ kemPublicKey }) {', '  return crypto.encapsulate(kemPublicKey);', '}',
  ]],
  ['u02', 'sign--key-from-caller', 'dsa-sign', 'crypto.sign with a private key the caller passes. Ours is ML-DSA-65', { family: 'ML-DSA', level: '65', category: 3 }, [
    "const crypto = require('node:crypto');", '', '// Signs with whatever key arrives. The parameter set comes with the key.',
    'function run({ data, dsaPrivateKey }) {', '  return crypto.sign(null, data, dsaPrivateKey);', '}',
  ]],
  ['u03', 'tls-server--no-group-named', 'tls-server-default', 'A TLS server that names no group. With the client of the same Node.js it agrees on X25519MLKEM768', { family: 'ML-KEM', level: '768', category: 3, tlsGroup: 'X25519MLKEM768' }, [
    "const tls = require('node:tls');", '', '// A TLS server with the key exchange groups the runtime gives it.',
    'function run({ key, cert }) {', '  return tls.createServer({ key, cert });', '}',
  ]],
  ['u04', 'tls-client--no-group-named', 'tls-client-default', 'A TLS client that names no group. With the server of the same Node.js it agrees on X25519MLKEM768', { family: 'ML-KEM', level: '768', category: 3, tlsGroup: 'X25519MLKEM768' }, [
    "const tls = require('node:tls');", '', '// A TLS client with the key exchange groups the runtime gives it.',
    'function run({ port, ca }) {', "  return tls.connect({ host: '127.0.0.1', port, servername: 'localhost', ca });", '}',
  ]],
];
for (const [row, name, op, how, expect, lines] of UNWRITTEN) {
  const file = `unwritten/${row}-${name}.js`;
  cases.push({ file, group: 'unwritten', op, row, how, expect: { ...expect, written: false } });
  write(file, plain(lines));
}

// ---------------------------------------------------------------------------
// Code that names a level and does not use it. A CBOM should list for each file
// the sets in `runs`, and no other. Most use no ML-KEM and no ML-DSA at all; some
// use the highest level and name a lower one they refuse.
// ---------------------------------------------------------------------------
const CRYPTO = "const crypto = require('node:crypto');";
const NEGATIVES = [
  ['n01', 'comment', 'The name is in a comment. The code only hashes', [], [
    CRYPTO, '', '// Fingerprint of a release. TODO: the ml-kem-512 key of the old installer was removed in 2026.',
    'function run({ data }) {', "  return crypto.createHash('sha256').update(data).digest('hex');", '}',
  ]],
  ['n02', 'message', 'The name is in the text of an error. No key is made', [], [
    '// Refuses a request that asks for the lowest level.', "const MESSAGE = 'ml-kem-512 keys are no longer accepted';", '',
    'function run() {', '  return new Error(MESSAGE).message;', '}',
  ]],
  ['n03', 'refused-list', 'The two lower levels are in a list of what the code refuses. The key it makes is ML-KEM-1024', ['ML-KEM-1024'], [
    CRYPTO, '', '// The two lower levels are the ones this service stopped making.', "const REFUSED = ['ml-kem-512', 'ml-kem-768'];", '',
    'function run({ requested }) {', "  if (REFUSED.includes(requested)) throw new Error('refused');", "  return crypto.generateKeyPairSync('ml-kem-1024');", '}',
  ]],
  ['n04', 'refused-by-comparison', 'The lowest level is refused by a comparison. The key the code makes is ML-KEM-1024', ['ML-KEM-1024'], [
    CRYPTO, '', '// The lowest level is refused before any key is made.',
    'function run({ requested }) {', "  if (requested === 'ml-kem-512') throw new Error('refused');", "  return crypto.generateKeyPairSync('ml-kem-1024');", '}',
  ]],
  ['n05', 'labels', 'The names are keys of a table of labels for a screen', [], [
    '// What the settings screen shows for each name.', "const LABELS = { 'ml-kem-512': 'category 1', 'ml-kem-768': 'category 3', 'ml-kem-1024': 'category 5' };", '',
    'function run() {', '  return Object.keys(LABELS).map((name) => `${name}: ${LABELS[name]}`);', '}',
  ]],
  ['n06', 'code-in-a-string', 'A call with the lowest level is inside a string: an example shown to users', [], [
    '// The text of a migration guide. The code below is shown, never run.', "const BEFORE = \"crypto.generateKeyPairSync('ml-kem-512')\";", '',
    'function run() {', '  return `Replace this call: ${BEFORE}`;', '}',
  ]],
  ['n07', 'own-function', 'A function of the project has the name of the API. No library is imported', [], [
    '// Names the folder where the keys of a kind are kept. It makes no key.', 'function generateKeyPairSync(type) {', '  return `keys/${type}`;', '}', '',
    'function run() {', "  return generateKeyPairSync('ml-kem-512');", '}',
  ]],
  ['n08', 'own-object', 'An object of the project is named crypto. It is not the module', [], [
    '// A registry of display names, kept under an unlucky name.', 'const crypto = {', '  generateKeyPairSync: (type) => ({ type, shown: type.toUpperCase() }),', '};', '',
    'function run() {', "  return crypto.generateKeyPairSync('ml-kem-512').shown;", '}',
  ]],
  ['n09', 'old-name-in-a-variable', 'The name sits in a variable, for a record, in a file that imports node:crypto. The code only hashes', [], [
    CRYPTO, '', '// Kept for the audit record. No key is made here.', "const previous = 'ml-kem-512';", '',
    'function run({ data }) {', "  return { was: previous, digest: crypto.createHash('sha256').update(data).digest('hex') };", '}',
  ]],
  ['n10', 'default-of-another-function', 'The lowest level is the default of a parameter of a function that writes a sentence. The key the code makes is ML-KEM-1024', ['ML-KEM-1024'], [
    CRYPTO, '', '// Writes a sentence for the audit page. It makes no key.', "function describe(type = 'ml-kem-512') {", '  return `until 2026 the keys were ${type}`;', '}', '',
    'function run() {', "  return { note: describe(), keys: crypto.generateKeyPairSync('ml-kem-1024') };", '}',
  ]],
  ['n11', 'x25519', 'An X25519 key pair. ML-KEM-768 is only in a comment', [], [
    CRYPTO, '', '// ml-kem-768 comes with the next release. Today the key is X25519.',
    'function run() {', "  return crypto.generateKeyPairSync('x25519');", '}',
  ]],
  ['n12', 'category-switch', 'The names are the cases of a switch that gives the category of a key for a report. No library is imported', [], [
    '// The NIST category of the type of a key, for a report. It makes no key.', 'function category(type) {', '  switch (type) {',
    "    case 'ml-kem-512':", '      return 1;', "    case 'ml-kem-768':", '      return 3;', "    case 'ml-kem-1024':", '      return 5;', '    default:', '      return 0;', '  }', '}', '',
    'function run({ requested }) {', '  return category(requested);', '}',
  ]],
  ['n13', 'refused-by-pattern', 'The two lower levels are in a pattern of what the code refuses. The key it makes is ML-KEM-1024', ['ML-KEM-1024'], [
    CRYPTO, '', '// The two lower levels, as a pattern.', 'const LOW = /^ml-kem-(512|768)$/;', '',
    'function run({ requested }) {', "  if (LOW.test(requested)) throw new Error('refused');", "  return crypto.generateKeyPairSync('ml-kem-1024');", '}',
  ]],
  ['n14', 'ml-dsa-refused-list', 'The two lower levels of ML-DSA are in a list of what the code refuses. The key it makes is ML-DSA-87', ['ML-DSA-87'], [
    CRYPTO, '', '// The two lower levels are the ones this service stopped making.', "const REFUSED = ['ml-dsa-44', 'ml-dsa-65'];", '',
    'function run({ requestedSignature }) {', "  if (REFUSED.includes(requestedSignature)) throw new Error('refused');", "  return crypto.generateKeyPairSync('ml-dsa-87');", '}',
  ]],
  ['n15', 'ml-dsa-refused-key', 'A signature is checked with a key the caller passes, after keys of the lowest level are refused. Ours is ML-DSA-65', ['ML-DSA-65'], [
    CRYPTO, '', '// Refuses a key of the lowest level before checking the signature.',
    'function run({ data, dsaPublicKey, dsaSignature }) {', "  if (dsaPublicKey.asymmetricKeyType === 'ml-dsa-44') throw new Error('refused');", '  return crypto.verify(null, data, dsaPublicKey, dsaSignature);', '}',
  ]],
  ['n16', 'tls-comment', 'A TLS server that accepts X25519 only. X25519MLKEM768 is in a comment', [], [
    "const tls = require('node:tls');", '', '// X25519MLKEM768 comes with the next release. Today the only group is X25519.',
    'function run({ key, cert }) {', "  return tls.createServer({ key, cert, ecdhCurve: 'X25519' });", '}',
  ]],
  ['n17', 'tls-refused-groups', 'The groups of the lower levels are in a list of what the code refuses. The group of the server is SecP384r1MLKEM1024', ['SecP384r1MLKEM1024'], [
    "const tls = require('node:tls');", '', '// The groups this server will not be started with.', "const REFUSED_GROUPS = ['MLKEM512', 'MLKEM768', 'X25519MLKEM768'];", '',
    'function run({ key, cert, requestedGroup }) {', "  if (REFUSED_GROUPS.includes(requestedGroup)) throw new Error('refused');", "  return tls.createServer({ key, cert, ecdhCurve: 'SecP384r1MLKEM1024' });", '}',
  ]],
  ['n18', 'old-name-beside-a-call', 'The lowest level sits in a variable, for a sentence, beside a call that makes ML-KEM-1024', ['ML-KEM-1024'], [
    CRYPTO, '', '// What this service made before. Kept for a sentence in the answer.', "const previous = 'ml-kem-512';", '',
    'function run() {', "  return { keys: crypto.generateKeyPairSync('ml-kem-1024'), note: `keys were ${previous} until 2026` };", '}',
  ]],
  ['n19', 'flag-name', 'The level is in the name of a flag. The key is X25519', [], [
    CRYPTO, '', '// A switch whose name has a level in it. The key is X25519.', 'const FLAGS = { ML_KEM_512_ENABLED: false };', '',
    'function run() {', "  if (FLAGS.ML_KEM_512_ENABLED) throw new Error('not built');", "  return crypto.generateKeyPairSync('x25519');", '}',
  ]],
  ['n20', 'names-hashed', 'The six names are in a list, in a file that imports node:crypto. The code only hashes the list', [], [
    CRYPTO, '', '// A fingerprint of the names the settings page offers. It makes no key.', "const NAMES = ['ml-kem-512', 'ml-kem-768', 'ml-kem-1024', 'ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87'];", '',
    'function run() {', "  return crypto.createHash('sha256').update(NAMES.join(',')).digest('hex');", '}',
  ]],
  ['n21', 'webcrypto-refused-list', 'The two lower levels are in a list of WebCrypto names the code refuses. The key it makes is ML-KEM-1024', ['ML-KEM-1024'], [
    '// The WebCrypto names this page no longer offers.', "const REFUSED = ['ML-KEM-512', 'ML-KEM-768'];", '',
    'function run({ requested }) {', "  if (REFUSED.includes(requested)) throw new Error('refused');", "  return crypto.subtle.generateKey({ name: 'ML-KEM-1024' }, false, ['encapsulateBits', 'decapsulateBits']);", '}',
  ]],
];
for (const [row, name, how, runs, lines] of NEGATIVES) {
  const file = `negative/${row}-${name}.js`;
  cases.push({ file, group: 'negative', op: row, row, how, expect: { negative: true, runs } });
  write(file, plain(lines));
}

writeFileSync(join(HERE, 'manifest.json'), `${JSON.stringify({ grids, tables, cases })}\n`);
const byGroup = {};
for (const item of cases) byGroup[item.group] = (byGroup[item.group] ?? 0) + 1;
console.log(`${cases.length} cases written: ${Object.entries(byGroup).map(([group, count]) => `${group} ${count}`).join(', ')}`);
