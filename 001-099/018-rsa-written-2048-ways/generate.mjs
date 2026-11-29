// Writes the stress cases. The grid: 8 uses of RSA, each written with 16 ways to
// reach the function and 16 ways to write the name or the options, every
// combination, 2,048 files. Around the grid: a few more ways that did not fit it,
// the padding of publicEncrypt, what build tools do to a require, and code that
// names RSA without using it. Each case is one file that exports run(input). The
// list of what was written, with what each case must do when run and what a CBOM
// should say of it, goes to manifest.json.
//
// Run it from this folder: node generate.mjs
// It needs nothing but Node.js. cases/built/ is made by build.mjs, not here.
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const OUT = join(HERE, 'cases');
const cases = [];
const grids = [];
const tables = [];

// Every folder this script writes is made again from nothing. cases/built/ and
// cases/node_modules/ are not its own, and stay.
for (const group of ['grid', 'more', 'padding', 'interop', 'negative']) rmSync(join(OUT, group), { recursive: true, force: true });

function write(file, text) {
  const full = join(OUT, file);
  mkdirSync(dirname(full), { recursive: true });
  writeFileSync(full, text.endsWith('\n') ? text : `${text}\n`);
}

const RSA = { rsa: true };
const CRYPTO = "const crypto = require('node:crypto');";
const EXTENSION = { cjs: 'js', esm: 'mjs', ts: 'ts' };

// ---------------------------------------------------------------------------
// One file of a case, from a use, a way to reach the function and a way to write
// the name. The format of the file (cjs, esm or ts) comes with the way to reach.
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
  const input = (ts ? use.typed : use.params) || (extra ? (ts ? '_input: unknown' : '_input') : '');
  const params = [input, extra].filter(Boolean).join(', ');
  const inner = [...(access.inner ? access.inner(use) : []), ...(written.inner ?? [])];
  const body = [...inner, `return ${use.call(access.ref(use), written.args ?? {})};`];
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
    return lines.join('\n');
  }
  lines.push(`${esm ? 'export ' : ''}${isAsync}function run(${params}) {`, ...body.map((line) => `  ${line}`), '}');
  if (!esm) lines.push('', 'module.exports = { run };');
  return lines.join('\n');
}

// ---------------------------------------------------------------------------
// Ways to write a name: the digest, the signature, the key type, the algorithm.
// What a use says about its name is in `name`, with the uses below.
// ---------------------------------------------------------------------------
const named = (name, how, make) => ({
  name,
  how,
  make: (use, format) => {
    const made = make(use.name, format);
    return { ...made, args: { name: made.expr } };
  },
});
const settingsFile = (format) => (format === 'cjs' ? "const settings = require('./settings.js');" : "import settings from './settings.mjs';");
const jsonFile = (format) => (format === 'cjs' ? "const settings = require('./settings.json');" : "import settings from './settings.json' with { type: 'json' };");
const NAME = {
  literal: { name: 'literal', how: 'The control: written in the call', make: () => ({ args: {} }) },
  constant: named('constant', 'The name in a constant of the file', (n) => ({ pre: `const ${n.constant} = ${n.literal};`, expr: n.constant })),
  localConstant: named('local-constant', 'The name in a constant inside the function', (n) => ({ inner: [`const ${n.local} = ${n.literal};`], expr: n.local })),
  variable: named('variable', 'The name in a variable set on another line', (n) => ({ inner: [`let ${n.local};`, `${n.local} = ${n.literal};`], expr: n.local })),
  objectProperty: named('object-property', 'The name in a property of an object of the file', (n) => ({ pre: `const settings = { ${n.key}: ${n.literal} };`, expr: `settings.${n.key}` })),
  frozenObject: named('frozen-object', 'The name in a property of a frozen object', (n) => ({ pre: `const settings = Object.freeze({ ${n.key}: ${n.literal} });`, expr: `settings.${n.key}` })),
  listItem: named('list-item', 'The name as the first item of a list', (n) => ({ pre: `const ALLOWED = [${n.literal}, ${n.second}];`, expr: 'ALLOWED[0]' })),
  otherFile: named('other-file', 'The name from another file of the project', (n, format) => ({ imports: settingsFile(format), expr: `settings.${n.key}` })),
  otherFileByName: named('other-file-by-name', 'The name from another file, taken by name', (n) => ({ imports: `const { ${n.key} } = require('./settings.js');`, expr: n.key })),
  jsonFile: named('json-file', 'The name from a JSON file of the project', (n, format) => ({ imports: jsonFile(format), expr: `settings.${n.key}` })),
  environment: named('environment', 'The name from an environment variable, with a default', (n) => ({ expr: `process.env.${n.env} || ${n.literal}` })),
  environmentNullish: named('environment-nullish', 'The name from an environment variable, with a default after ??', (n) => ({ expr: `process.env.${n.env} ?? ${n.literal}` })),
  parameterDefault: named('parameter-default', 'The name in a parameter with a default value', (n) => ({ param: `${n.local} = ${n.literal}`, expr: n.local })),
  oneOfTwo: named('one-of-two', 'One of two names, both RSA', (n) => ({ param: 'other', paramTs: 'other?: boolean', expr: `other ? ${n.second} : ${n.literal}` })),
  template: named('template', 'The name in a template literal with nothing inside', (n) => ({ expr: n.literal.replaceAll("'", '`') })),
  templateConstant: named('template-constant', 'The name in a template literal with a constant inside', (n) => ({ inner: ['const bits = 256;'], expr: n.template })),
  joined: named('joined', 'The name as two strings joined with +', (n) => ({ expr: n.joined })),
  lowerCaseCall: named('lower-case-call', 'The name turned to lower case in the call', (n) => ({ expr: `${n.literal.toUpperCase()}.toLowerCase()` })),
  lowerCase: named('lower-case', 'The name in lower case', (n) => ({ expr: n.literal.toLowerCase() })),
  otherSpelling: named('other-spelling', 'Another spelling the runtime accepts', (n) => ({ expr: n.otherSpelling })),
  standardSpelling: named('standard-spelling', 'The spelling of the standards', (n) => ({ expr: n.standardSpelling })),
  classField: {
    name: 'class-field',
    how: 'The name in a field of the class',
    make: (use) => ({ fields: { name: use.name.local, type: 'string', value: use.name.literal }, args: { name: `this.${use.name.local}` } }),
  },
};

// Ways to write an object: the options of a call, a WebCrypto algorithm, the header
// of a token. What a use says about its object is in `object`, with the uses below.
const shaped = (name, how, make) => ({ name, how, make: (use, format) => make(use.object, format) });
const OBJECT = {
  constant: shaped('object-constant', 'The object in a constant of the file', (o) => ({ pre: `const ${o.constant} = ${o.literal};`, args: { object: o.constant } })),
  local: shaped('object-name', 'The object under a name, inside the function', (o) => ({ inner: [`const ${o.local} = ${o.literal};`], args: { object: o.local } })),
  otherFile: shaped('object-other-file', 'The object from another file of the project', (o, format) => ({
    imports: format === 'cjs' ? `const { ${o.constant} } = require('./settings.js');` : `import { ${o.constant} } from './settings.mjs';`,
    args: { object: o.constant },
  })),
  spread: shaped('object-spread', 'The object spread from a base', (o) => ({ pre: `const BASE = ${o.base};`, args: { object: o.spread } })),
  assign: shaped('object-assign', 'The object joined with Object.assign', (o) => ({ pre: `const BASE = ${o.base};`, args: { object: o.assign } })),
  fromFunction: shaped('object-function', 'The object returned by a function', (o) => ({
    pre: `function ${o.function}(${o.functionParams ?? ''}) {\n  return ${o.functionBody ?? o.literal};\n}`,
    args: { object: o.functionCall ?? `${o.function}()` },
  })),
  parameterDefault: shaped('object-parameter-default', 'The object in a parameter with a default value', (o) => ({ param: `${o.local} = ${o.literal}`, args: { object: o.local } })),
  frozen: shaped('object-frozen', 'The object frozen, in a constant of the file', (o) => ({ pre: `const ${o.constant} = Object.freeze(${o.literal});`, args: { object: o.constant } })),
  listItem: shaped('object-list-item', 'The object as the first item of a list', (o) => ({ pre: `const CHOICES = [${o.literal}];`, args: { object: 'CHOICES[0]' } })),
  property: shaped('object-property-of-object', 'The object in a property of an object of the file', (o) => ({ pre: `const settings = { ${o.key}: ${o.literal} };`, args: { object: `settings.${o.key}` } })),
  classField: {
    name: 'object-class-field',
    how: 'The object in a field of the class',
    make: (use) => ({ fields: { name: use.object.local, type: use.object.type, value: use.object.literal }, args: { object: `this.${use.object.local}` } }),
  },
};

// ---------------------------------------------------------------------------
// The eight uses of the grid.
// ---------------------------------------------------------------------------
const USES = {
  enc: {
    folder: 'encrypt',
    title: 'node:crypto, encrypt: publicEncrypt with OAEP and SHA-256',
    what: 'Encrypt with RSA: OAEP and SHA-256',
    member: 'publicEncrypt',
    other: 'seal',
    kept: 'encrypt',
    className: 'Vault',
    params: '{ publicKey, secret }',
    typed: '{ publicKey, secret }: { publicKey: KeyObject; secret: Buffer }',
    typeImport: 'KeyObject',
    call: (fn, a) => `${fn}(${a.object ?? `{ key: publicKey, oaepHash: ${a.name ?? "'sha256'"} }`}, secret)`,
    name: { literal: "'sha256'", second: "'sha512'", constant: 'OAEP_HASH', local: 'hash', key: 'oaepHash', env: 'OAEP_HASH', template: '`sha${bits}`', joined: "'sha' + '256'" },
    object: {
      literal: "{ key: publicKey, oaepHash: 'sha256' }",
      local: 'options',
      base: "{ oaepHash: 'sha256' }",
      spread: '{ ...BASE, key: publicKey }',
      assign: 'Object.assign({ key: publicKey }, BASE)',
      function: 'sealOptions',
      functionParams: 'key',
      functionBody: "{ key, oaepHash: 'sha256' }",
      functionCall: 'sealOptions(publicKey)',
    },
    settings: { oaepHash: 'sha256' },
    expect: { ...RSA, scheme: 'oaep', digest: 'sha-256' },
  },
  sig: {
    folder: 'sign',
    title: 'node:crypto, sign: createSign with RSA-SHA256',
    what: 'Sign with RSA: PKCS #1 v1.5 and SHA-256',
    member: 'createSign',
    other: 'signer',
    kept: 'makeSigner',
    className: 'Signer',
    params: '{ privateKey, data }',
    typed: '{ privateKey, data }: { privateKey: KeyObject; data: Buffer }',
    typeImport: 'KeyObject',
    call: (fn, a) => `${fn}(${a.name ?? "'RSA-SHA256'"}).update(data).sign(privateKey)`,
    name: {
      literal: "'RSA-SHA256'", second: "'RSA-SHA512'", constant: 'SIGNATURE', local: 'algorithm', key: 'signature', env: 'SIGNATURE',
      template: '`RSA-SHA${bits}`', joined: "'RSA-' + 'SHA256'", otherSpelling: "'rsa-sha256'", standardSpelling: "'sha256WithRSAEncryption'",
    },
    settings: { signature: 'RSA-SHA256' },
    expect: { ...RSA, scheme: 'pkcs1-sign' },
  },
  gen: {
    folder: 'key-pair',
    title: 'node:crypto, key pair: generateKeyPairSync with rsa and 3,072 bits',
    what: 'Make an RSA key pair of 3,072 bits',
    member: 'generateKeyPairSync',
    other: 'newKeyPair',
    kept: 'makeKeys',
    className: 'KeyMaker',
    params: '',
    typed: '',
    call: (fn, a) => `${fn}(${a.name ?? "'rsa'"}, ${a.object ?? `{ modulusLength: ${a.bits ?? '3072'} }`})`,
    name: { literal: "'rsa'", second: "'rsa-pss'", constant: 'KEY_TYPE', local: 'type', key: 'keyType', env: 'KEY_TYPE' },
    object: { literal: '{ modulusLength: 3072 }', local: 'options', base: '{ modulusLength: 3072 }', spread: '{ ...BASE }', assign: 'Object.assign({}, BASE)', function: 'keyOptions' },
    settings: { keyType: 'rsa' },
    expect: { ...RSA, scheme: 'keygen', bits: '3072' },
  },
  wsign: {
    folder: 'webcrypto-sign',
    title: 'WebCrypto, sign: subtle.sign with RSA-PSS',
    what: 'Sign with RSA through WebCrypto: RSA-PSS',
    className: 'Signer',
    params: '{ signingKey, data }',
    typed: '{ signingKey, data }: { signingKey: CryptoKey; data: BufferSource }',
    call: (subtle, a) => `${subtle}.sign(${a.object ?? `{ name: ${a.name ?? "'RSA-PSS'"}, saltLength: 32 }`}, signingKey, data)`,
    name: { literal: "'RSA-PSS'", constant: 'ALGORITHM_NAME', local: 'name', env: 'SIGN_ALGORITHM', joined: "'RSA-' + 'PSS'" },
    object: {
      literal: "{ name: 'RSA-PSS', saltLength: 32 }", constant: 'RSA_PSS', local: 'algorithm', key: 'signing', function: 'signingAlgorithm',
      base: "{ name: 'RSA-PSS' }", spread: '{ ...BASE, saltLength: 32 }', type: 'RsaPssParams',
    },
    expect: { ...RSA, scheme: 'pss' },
  },
  wenc: {
    folder: 'webcrypto-encrypt',
    title: 'WebCrypto, encrypt: subtle.encrypt with RSA-OAEP',
    what: 'Encrypt with RSA through WebCrypto: RSA-OAEP',
    className: 'Vault',
    params: '{ encryptionKey, secret }',
    typed: '{ encryptionKey, secret }: { encryptionKey: CryptoKey; secret: BufferSource }',
    call: (subtle, a) => `${subtle}.encrypt(${a.object ?? `{ name: ${a.name ?? "'RSA-OAEP'"} }`}, encryptionKey, secret)`,
    name: { literal: "'RSA-OAEP'", constant: 'ALGORITHM_NAME', local: 'name', env: 'SEAL_ALGORITHM', joined: "'RSA-' + 'OAEP'" },
    object: {
      literal: "{ name: 'RSA-OAEP' }", constant: 'RSA_OAEP', local: 'algorithm', key: 'sealing', function: 'sealingAlgorithm',
      base: "{ name: 'RSA-OAEP' }", spread: '{ ...BASE }', type: 'RsaOaepParams',
    },
    expect: { ...RSA, scheme: 'oaep' },
  },
  wgen: {
    folder: 'webcrypto-key-pair',
    title: 'WebCrypto, key pair: subtle.generateKey with 3,072 bits',
    what: 'Make an RSA key pair of 3,072 bits through WebCrypto',
    className: 'KeyMaker',
    params: '',
    typed: '',
    call: (subtle, a) => `${subtle}.generateKey(${a.object ?? `{ name: ${a.name ?? "'RSASSA-PKCS1-v1_5'"}, modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }`}, false, ['sign', 'verify'])`,
    name: { literal: "'RSASSA-PKCS1-v1_5'", constant: 'ALGORITHM_NAME', local: 'name', env: 'KEY_ALGORITHM', joined: "'RSASSA-PKCS1' + '-v1_5'" },
    object: {
      literal: "{ name: 'RSASSA-PKCS1-v1_5', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }",
      constant: 'RSA_KEY', local: 'algorithm', key: 'keys', function: 'keyAlgorithm',
      base: "{ name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }", spread: '{ ...BASE, modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]) }', type: 'RsaHashedKeyGenParams',
    },
    expect: { ...RSA, scheme: 'keygen', bits: '3072' },
  },
  jwt: {
    folder: 'token-sign',
    title: 'jsonwebtoken, sign: jwt.sign with RS256',
    what: 'Sign a token with RS256, through jsonwebtoken',
    member: 'sign',
    other: 'signToken',
    kept: 'signToken',
    className: 'Issuer',
    params: '{ privateKeyPem }',
    typed: '{ privateKeyPem }: { privateKeyPem: string }',
    call: (fn, a) => `${fn}({ sub: 'user-1' }, privateKeyPem, ${a.object ?? `{ algorithm: ${a.name ?? "'RS256'"} }`})`,
    name: { literal: "'RS256'", second: "'PS256'", constant: 'ALGORITHM', local: 'algorithm', key: 'tokenAlgorithm', env: 'TOKEN_ALGORITHM', template: '`RS${bits}`' },
    object: { literal: "{ algorithm: 'RS256' }", constant: 'SIGN_OPTIONS', local: 'options', base: "{ algorithm: 'RS256' }", spread: '{ ...BASE }' },
    settings: { tokenAlgorithm: 'RS256' },
    expect: { ...RSA, scheme: 'pkcs1-sign' },
  },
  jwe: {
    folder: 'token-encrypt',
    title: 'jose, encrypt: CompactEncrypt with RSA-OAEP-256',
    what: 'Encrypt a token: RSA-OAEP-256 carries the content key, through jose',
    member: 'CompactEncrypt',
    other: 'TokenSealer',
    kept: 'TokenSealer',
    className: 'Sealer',
    params: '{ publicKey, secret }',
    typed: '{ publicKey, secret }: { publicKey: KeyObject; secret: Uint8Array }',
    typeImport: 'KeyObject',
    call: (cls, a) => `new ${cls}(secret).setProtectedHeader(${a.object ?? `{ alg: ${a.name ?? "'RSA-OAEP-256'"}, enc: 'A256GCM' }`}).encrypt(publicKey)`,
    name: { literal: "'RSA-OAEP-256'", second: "'RSA-OAEP'", constant: 'KEY_ALGORITHM', local: 'algorithm', key: 'keyAlgorithm', env: 'KEY_ALGORITHM', template: '`RSA-OAEP-${bits}`' },
    object: { literal: "{ alg: 'RSA-OAEP-256', enc: 'A256GCM' }", constant: 'HEADER', local: 'header', base: "{ alg: 'RSA-OAEP-256', enc: 'A256GCM' }", spread: '{ ...BASE }' },
    settings: { keyAlgorithm: 'RSA-OAEP-256' },
    expect: { ...RSA, scheme: 'oaep' },
  },
};

// ---------------------------------------------------------------------------
// Ways to reach a function of a module: node:crypto and jsonwebtoken.
// ---------------------------------------------------------------------------
const typeLine = (use) => (use.typeImport ? `\nimport type { ${use.typeImport} } from 'node:crypto';` : '');
const way = (format) => (name, how, head, ref, more = {}) => ({ name, how, format, head, ref, ...more });
const cjs = way('cjs');
const esm = way('esm');
const ts = way('ts');

function moduleAccess({ spec, module, renamed, library }) {
  const quoted = `'${spec}'`;
  return {
    control: cjs('control', `The control: const ${module} = require(${quoted})`, () => `const ${module} = require(${quoted});`, (u) => `${module}.${u.member}`),
    noPrefix: cjs('no-prefix', "require('crypto'), without the node: prefix", () => `const ${module} = require('crypto');`, (u) => `${module}.${u.member}`),
    byName: cjs('by-name', 'The function taken by name from the module', (u) => `const { ${u.member} } = require(${quoted});`, (u) => u.member),
    renamed: cjs('renamed', 'The function taken under another name', (u) => `const { ${u.member}: ${u.other} } = require(${quoted});`, (u) => u.other),
    moduleRenamed: cjs('module-renamed', 'The module under another name', () => `const ${renamed} = require(${quoted});`, (u) => `${renamed}.${u.member}`),
    byNameLater: cjs('by-name-later', 'The function taken by name on a later line', (u) => `const ${module} = require(${quoted});\n\nconst { ${u.member} } = ${module};`, (u) => u.member),
    requireProperty: cjs('require-property', 'The function as a property of the require call', (u) => `const ${u.member} = require(${quoted}).${u.member};`, (u) => u.member),
    kept: cjs('kept', 'The function kept in a variable', (u) => `const ${module} = require(${quoted});\n\nconst ${u.kept} = ${module}.${u.member};`, (u) => u.kept),
    brackets: cjs('brackets', 'The function reached with brackets', () => `const ${module} = require(${quoted});`, (u) => `${module}['${u.member}']`),
    inPlace: cjs('in-place', 'No name for the module: the require call used in place', () => '', (u) => `require(${quoted}).${u.member}`),
    inside: cjs('inside', 'require inside the function', () => '', (u) => `${module}.${u.member}`, { inner: () => [`const ${module} = require(${quoted});`] }),
    inClass: cjs('class', 'Inside a method of a class', () => `const ${module} = require(${quoted});`, (u) => `${module}.${u.member}`, { isClass: true }),
    reExported: cjs('re-exported', 'The module re-exported by a file of the project', () => `const ${module} = require('${library}');`, (u) => `${module}.${u.member}`),
    builtin: cjs('builtin', `process.getBuiltinModule(${quoted})`, () => `const ${module} = process.getBuiltinModule(${quoted});`, (u) => `${module}.${u.member}`),
    esmDefault: esm('esm-default', 'ES module, default import', () => `import ${module} from ${quoted};`, (u) => `${module}.${u.member}`),
    esmDefaultByName: esm('esm-default-by-name', 'ES module, default import, then the function taken by name', (u) => `import ${module} from ${quoted};\n\nconst { ${u.member} } = ${module};`, (u) => u.member),
    esmByName: esm('esm-by-name', 'ES module, the function imported by name', (u) => `import { ${u.member} } from ${quoted};`, (u) => u.member),
    esmRenamed: esm('esm-renamed', 'ES module, the function imported under another name', (u) => `import { ${u.member} as ${u.other} } from ${quoted};`, (u) => u.other),
    esmNamespace: esm('esm-namespace', 'ES module, namespace import', () => `import * as ${module} from ${quoted};`, (u) => `${module}.${u.member}`),
    esmDynamic: esm('esm-dynamic', 'ES module, await import inside the function', () => '', (u) => `${module}.${u.member}`, {
      async: true,
      inner: () => [spec === 'node:crypto' ? `const ${module} = await import(${quoted});` : `const { default: ${module} } = await import(${quoted});`],
    }),
    esmCreateRequire: esm(
      'esm-create-require',
      'ES module, require made with createRequire',
      () => `import { createRequire } from 'node:module';\n\nconst require = createRequire(import.meta.url);\nconst ${module} = require(${quoted});`,
      (u) => `${module}.${u.member}`,
    ),
    tsNamespace: ts('ts-namespace', 'TypeScript, namespace import, with types', (u) => `import * as ${module} from ${quoted};${typeLine(u)}`, (u) => `${module}.${u.member}`),
    tsByName: ts('ts-by-name', 'TypeScript, the function imported by name, with types', (u) => `import { ${u.member} } from ${quoted};${typeLine(u)}`, (u) => u.member),
    tsDefault: ts('ts-default', 'TypeScript, default import, with types', (u) => `import ${module} from ${quoted};${typeLine(u)}`, (u) => `${module}.${u.member}`),
  };
}
const NODE = moduleAccess({ spec: 'node:crypto', module: 'crypto', renamed: 'nodeCrypto', library: './lib/crypto.js' });
const JWT = moduleAccess({ spec: 'jsonwebtoken', module: 'jwt', renamed: 'tokens', library: './lib/jwt.js' });

// Ways to reach a class of jose.
const JOSE = {
  control: cjs('control', "The control: the class taken by name from require('jose')", (u) => `const { ${u.member} } = require('jose');`, (u) => u.member),
  renamed: cjs('renamed', 'The class taken under another name', (u) => `const { ${u.member}: ${u.other} } = require('jose');`, (u) => u.other),
  library: cjs('library', 'The library under a name', () => "const jose = require('jose');", (u) => `jose.${u.member}`),
  byNameLater: cjs('by-name-later', 'The class taken by name on a later line', (u) => `const jose = require('jose');\n\nconst { ${u.member} } = jose;`, (u) => u.member),
  requireProperty: cjs('require-property', 'The class as a property of the require call', (u) => `const ${u.member} = require('jose').${u.member};`, (u) => u.member),
  kept: cjs('kept', 'The class kept in a variable', (u) => `const jose = require('jose');\n\nconst ${u.kept} = jose.${u.member};`, (u) => u.kept),
  inside: cjs('inside', 'require inside the function', () => '', (u) => u.member, { inner: (u) => [`const { ${u.member} } = require('jose');`] }),
  inClass: cjs('class', 'Inside a method of a class', (u) => `const { ${u.member} } = require('jose');`, (u) => u.member, { isClass: true }),
  reExported: cjs('re-exported', 'The library re-exported by a file of the project', (u) => `const { ${u.member} } = require('./lib/jose.js');`, (u) => u.member),
  esmByName: esm('esm-by-name', 'ES module, the class imported by name', (u) => `import { ${u.member} } from 'jose';`, (u) => u.member),
  esmRenamed: esm('esm-renamed', 'ES module, the class imported under another name', (u) => `import { ${u.member} as ${u.other} } from 'jose';`, (u) => u.other),
  esmNamespace: esm('esm-namespace', 'ES module, namespace import', () => "import * as jose from 'jose';", (u) => `jose.${u.member}`),
  esmDynamic: esm('esm-dynamic', 'ES module, await import inside the function', () => '', (u) => u.member, { async: true, inner: (u) => [`const { ${u.member} } = await import('jose');`] }),
  esmCreateRequire: esm(
    'esm-create-require',
    'ES module, require made with createRequire',
    (u) => `import { createRequire } from 'node:module';\n\nconst require = createRequire(import.meta.url);\nconst { ${u.member} } = require('jose');`,
    (u) => u.member,
  ),
  tsByName: ts('ts-by-name', 'TypeScript, the class imported by name, with types', (u) => `import { ${u.member} } from 'jose';${typeLine(u)}`, (u) => u.member),
  tsNamespace: ts('ts-namespace', 'TypeScript, namespace import, with types', (u) => `import * as jose from 'jose';${typeLine(u)}`, (u) => `jose.${u.member}`),
};

// Ways to reach subtle.
const reach = (name, how, format, head, subtle, more = {}) => ({ name, how, format, head: () => head, ref: () => subtle, ...more });
const WEB = {
  control: reach('control', "The control: crypto.subtle of require('node:crypto')", 'cjs', CRYPTO, 'crypto.subtle'),
  global: reach('global', 'The global crypto, with no import', 'cjs', '', 'crypto.subtle'),
  globalThis: reach('global-this', 'globalThis.crypto', 'cjs', '', 'globalThis.crypto.subtle'),
  subtleByName: reach('subtle-by-name', 'subtle taken by name from the module', 'cjs', "const { subtle } = require('node:crypto');", 'subtle'),
  webcryptoByName: reach('webcrypto-by-name', 'webcrypto taken by name from the module', 'cjs', "const { webcrypto } = require('node:crypto');", 'webcrypto.subtle'),
  webcryptoNoPrefix: reach('webcrypto-no-prefix', "webcrypto taken by name from require('crypto')", 'cjs', "const { webcrypto } = require('crypto');", 'webcrypto.subtle'),
  subtleOfWebcrypto: reach('subtle-of-webcrypto', 'subtle taken from webcrypto of the module', 'cjs', "const { subtle } = require('node:crypto').webcrypto;", 'subtle'),
  subtleOfGlobal: reach('subtle-of-global', 'subtle taken by name from the global', 'cjs', 'const { subtle } = globalThis.crypto;', 'subtle'),
  subtleKept: reach('subtle-kept', 'subtle of the global kept in a constant', 'cjs', 'const subtle = crypto.subtle;', 'subtle'),
  globalRenamed: reach('global-renamed', 'The global under another name', 'cjs', 'const webCrypto = globalThis.crypto;', 'webCrypto.subtle'),
  subtleInside: reach('subtle-inside', 'subtle taken inside the function', 'cjs', '', 'subtle', { inner: () => ['const { subtle } = crypto;'] }),
  inClass: reach('class', 'Inside a method of a class', 'cjs', '', 'crypto.subtle', { isClass: true }),
  esmWebcrypto: reach('esm-webcrypto', 'ES module, webcrypto imported by name', 'esm', "import { webcrypto } from 'node:crypto';", 'webcrypto.subtle'),
  esmSubtle: reach('esm-subtle', 'ES module, subtle imported by name', 'esm', "import { subtle } from 'node:crypto';", 'subtle'),
  esmDefault: reach('esm-default', 'ES module, default import of the module', 'esm', "import crypto from 'node:crypto';", 'crypto.subtle'),
  tsGlobal: reach('ts-global', 'TypeScript, the global, with types', 'ts', '', 'crypto.subtle'),
};

// ---------------------------------------------------------------------------
// The grid: for each use, 16 ways to reach by 16 ways to write.
// ---------------------------------------------------------------------------
const NODE_GRID = [
  NODE.control, NODE.noPrefix, NODE.byName, NODE.byNameLater, NODE.requireProperty, NODE.kept, NODE.inPlace, NODE.inside,
  NODE.inClass, NODE.reExported, NODE.esmDefault, NODE.esmByName, NODE.esmNamespace, NODE.esmDynamic, NODE.tsByName, NODE.tsDefault,
];
const JWT_GRID = [
  JWT.control, JWT.byName, JWT.moduleRenamed, JWT.byNameLater, JWT.requireProperty, JWT.kept, JWT.brackets, JWT.inPlace,
  JWT.inside, JWT.inClass, JWT.reExported, JWT.esmDefault, JWT.esmDefaultByName, JWT.esmDynamic, JWT.esmCreateRequire, JWT.tsDefault,
];
const JOSE_GRID = Object.values(JOSE);
const WEB_GRID = Object.values(WEB);

const size = (name, how, bits, pre) => ({ name, how, make: () => ({ pre, args: { bits } }) });
const SIZE_PRODUCT = size('size-product', 'The size as a product', '3 * 1024');
const OPTIONS_NAME = { ...OBJECT.local, name: 'options-name', how: 'The options under a name' };
const OPTIONS_SPREAD = { ...OBJECT.spread, name: 'options-spread', how: 'The options spread from defaults' };
const OPTIONS_ASSIGN = { ...OBJECT.assign, name: 'options-assign', how: 'The options joined with Object.assign' };
const OPTIONS_FUNCTION = { ...OBJECT.fromFunction, name: 'options-function', how: 'The options returned by a function' };
const TOKEN_VALUES = [
  NAME.literal, NAME.constant, NAME.localConstant, NAME.variable, OBJECT.local, OBJECT.constant, NAME.otherFile, NAME.jsonFile,
  NAME.environment, NAME.oneOfTwo, OBJECT.spread, NAME.parameterDefault, NAME.classField, NAME.frozenObject, NAME.listItem, NAME.templateConstant,
];
const WEB_VALUES = [
  NAME.literal, OBJECT.constant, OBJECT.local, NAME.constant, NAME.variable, NAME.lowerCase, OBJECT.otherFile, OBJECT.spread,
  OBJECT.fromFunction, NAME.environment, OBJECT.parameterDefault, OBJECT.frozen, OBJECT.listItem, OBJECT.property, OBJECT.classField, NAME.joined,
];
const GRID = [
  ['enc', NODE_GRID, [
    NAME.literal, NAME.constant, NAME.localConstant, NAME.variable, NAME.objectProperty, NAME.otherFile, NAME.environment, NAME.parameterDefault,
    NAME.oneOfTwo, NAME.templateConstant, NAME.joined, NAME.classField, OPTIONS_NAME, OPTIONS_SPREAD, OPTIONS_ASSIGN, OPTIONS_FUNCTION,
  ]],
  ['sig', NODE_GRID, [
    NAME.literal, NAME.constant, NAME.localConstant, NAME.variable, NAME.objectProperty, NAME.frozenObject, NAME.listItem, NAME.otherFile,
    NAME.jsonFile, NAME.environment, NAME.parameterDefault, NAME.oneOfTwo, NAME.templateConstant, NAME.joined, NAME.lowerCaseCall, NAME.classField,
  ]],
  ['gen', NODE_GRID, [
    NAME.literal, NAME.constant, NAME.localConstant, NAME.variable, NAME.objectProperty, NAME.frozenObject, NAME.listItem, NAME.otherFile,
    NAME.jsonFile, NAME.environment, NAME.parameterDefault, NAME.oneOfTwo, OPTIONS_NAME, OPTIONS_SPREAD, OPTIONS_FUNCTION, SIZE_PRODUCT,
  ]],
  ['wsign', WEB_GRID, WEB_VALUES],
  ['wenc', WEB_GRID, WEB_VALUES],
  ['wgen', WEB_GRID, WEB_VALUES],
  ['jwt', JWT_GRID, TOKEN_VALUES],
  ['jwe', JOSE_GRID, TOKEN_VALUES],
];

const asObject = (settings) => `{ ${Object.entries(settings).map(([key, value]) => `${key}: '${value}'`).join(', ')} }`;
for (const [op, ways, values] of GRID) {
  const use = USES[op];
  if (ways.length !== 16 || values.length !== 16) throw new Error(`${op}: the grid is ${ways.length} by ${values.length}, not 16 by 16`);
  for (const access of ways) {
    for (const value of values) {
      const file = `grid/${use.folder}/${access.name}--${value.name}.${EXTENSION[access.format]}`;
      cases.push({ file, group: 'grid', op, access: access.name, value: value.name, expect: use.expect });
      write(file, render(use, access, value));
    }
  }
  grids.push({ op, folder: use.folder, title: use.title, access: ways.map((item) => [item.name, item.how]), values: values.map((item) => [item.name, item.how]) });

  // The files the cases of this use read from the project.
  const folder = `grid/${use.folder}`;
  if (use.settings) {
    write(`${folder}/settings.js`, `// Names the cases of this folder read from another file.\nmodule.exports = ${asObject(use.settings)};`);
    write(`${folder}/settings.mjs`, `// Names the cases of this folder read from another file.\nexport default ${asObject(use.settings)};`);
    write(`${folder}/settings.json`, JSON.stringify(use.settings, null, 2));
  } else {
    write(`${folder}/settings.js`, `// The algorithm the cases of this folder read from another file.\nmodule.exports = { ${use.object.constant}: ${use.object.literal} };`);
    write(`${folder}/settings.mjs`, `// The algorithm the cases of this folder read from another file.\nexport const ${use.object.constant} = ${use.object.literal};`);
  }
}
for (const [folder, library, spec] of [['encrypt', 'crypto', 'node:crypto'], ['sign', 'crypto', 'node:crypto'], ['key-pair', 'crypto', 'node:crypto'], ['token-sign', 'jwt', 'jsonwebtoken'], ['token-encrypt', 'jose', 'jose']]) {
  write(`grid/${folder}/lib/${library}.js`, `// The project's own door to the library.\nmodule.exports = require('${spec}');`);
}
if (cases.length !== 2048) throw new Error(`the grid has ${cases.length} cases, not 2,048`);

// ---------------------------------------------------------------------------
// More ways, one at a time: what did not fit the 16 of the grid.
// ---------------------------------------------------------------------------
function more(op, access, value) {
  const use = USES[op];
  const name = access.name === 'control' ? value.name : access.name;
  const file = `more/${use.folder}--${name}.${EXTENSION[access.format]}`;
  cases.push({ file, group: 'more', op, access: access.name, value: value.name, expect: use.expect, how: `${use.what}. ${access.name === 'control' ? value.how : access.how}` });
  write(file, render(use, access, value));
}
for (const op of ['enc', 'sig', 'gen']) {
  for (const access of [NODE.renamed, NODE.moduleRenamed, NODE.brackets, NODE.builtin, NODE.esmRenamed, NODE.esmCreateRequire, NODE.tsNamespace]) more(op, access, NAME.literal);
}
for (const value of [NAME.otherFileByName, NAME.environmentNullish, NAME.template, NAME.otherSpelling, NAME.standardSpelling]) more('sig', NODE.control, value);
for (const value of [size('size-constant', 'The size in a constant of the file', 'KEY_BITS', 'const KEY_BITS = 3072;'), size('size-hexadecimal', 'The size in hexadecimal', '0xc00'), OPTIONS_ASSIGN, NAME.classField]) more('gen', NODE.control, value);
more('wenc', WEB.control, { name: 'algorithm-string', how: 'The algorithm as a string', make: () => ({ args: { object: "'RSA-OAEP'" } }) });
more('wgen', WEB.control, {
  name: 'digest-object',
  how: 'The digest written as an object',
  make: () => ({ args: { object: "{ name: 'RSASSA-PKCS1-v1_5', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: { name: 'SHA-256' } }" } }),
});
more('wsign', WEB.control, { name: 'one-of-two', how: 'One of two names, both RSA', make: () => ({ param: 'legacy', args: { object: "{ name: legacy ? 'RSASSA-PKCS1-v1_5' : 'RSA-PSS', saltLength: 32 }" } }) });
write('more/settings.js', "// Names the cases of this folder read from another file.\nmodule.exports = { signature: 'RSA-SHA256' };");
for (const [name, how, lines] of [
  ['callback', 'The asynchronous call, with a callback', [
    CRYPTO, '', `// ${USES.gen.what}. The asynchronous call, with a callback.`, 'function run() {', '  return new Promise((resolve, reject) => {',
    "    crypto.generateKeyPair('rsa', { modulusLength: 3072 }, (error, publicKey, privateKey) => {", '      if (error) reject(error);', '      else resolve({ publicKey, privateKey });', '    });', '  });', '}', '', 'module.exports = { run };',
  ]],
  ['promisified', 'The asynchronous call, promisified', [
    CRYPTO, "const { promisify } = require('node:util');", '', 'const generateKeyPair = promisify(crypto.generateKeyPair);', '', `// ${USES.gen.what}. The asynchronous call, promisified.`, 'function run() {',
    "  return generateKeyPair('rsa', { modulusLength: 3072 });", '}', '', 'module.exports = { run };',
  ]],
]) {
  const file = `more/${USES.gen.folder}--${name}.js`;
  cases.push({ file, group: 'more', op: 'gen', access: name, value: 'literal', expect: USES.gen.expect, how: `${USES.gen.what}. ${how}` });
  write(file, lines.join('\n'));
}

// ---------------------------------------------------------------------------
// The padding of publicEncrypt, by how the constant is written.
// ---------------------------------------------------------------------------
function plain({ head, what, how, params, inner, body }) {
  const lines = [];
  if (head) lines.push(head, '');
  lines.push(`// ${what}. ${how}.`, `function run(${params}) {`, ...(inner ?? []).map((line) => `  ${line}`), `  ${body}`, '}', '', 'module.exports = { run };');
  return lines.join('\n');
}
const PADDINGS = {
  pkcs1: { constant: 'RSA_PKCS1_PADDING', number: 1, what: 'Encrypt with RSA: PKCS #1 v1.5 padding', data: 'secret', expect: { ...RSA, scheme: 'not-oaep' } },
  oaep: { constant: 'RSA_PKCS1_OAEP_PADDING', number: 4, what: 'Encrypt with RSA: OAEP, the padding named in the call', data: 'secret', expect: { ...RSA, scheme: 'oaep' } },
  none: { constant: 'RSA_NO_PADDING', number: 3, what: 'Encrypt with RSA and no padding', data: 'block', expect: { ...RSA, scheme: 'not-oaep' } },
};
const PADDING_FORMS = [
  ['p01', 'The control: crypto.constants.NAME', 'control', (p) => ({ head: CRYPTO, value: `crypto.constants.${p.constant}` })],
  ['p02', 'constants taken by name from the module', 'constants-by-name', (p) => ({ head: "const { constants, publicEncrypt } = require('node:crypto');", fn: 'publicEncrypt', value: `constants.${p.constant}` })],
  ['p03', 'The constant taken by name', 'constant-by-name', (p) => ({ head: `${CRYPTO}\n\nconst { ${p.constant} } = crypto.constants;`, value: p.constant })],
  ['p04', "The constant from require('node:constants')", 'constants-module', (p) => ({ head: `${CRYPTO}\nconst constants = require('node:constants');`, value: `constants.${p.constant}` })],
  ['p05', 'The number', 'number', (p) => ({ head: CRYPTO, value: String(p.number) })],
  ['p06', 'The constant under a name', 'under-a-name', (p) => ({ head: CRYPTO, inner: [`const padding = crypto.constants.${p.constant};`], property: 'padding' })],
];
for (const [op, p] of Object.entries(PADDINGS)) {
  for (const [row, how, name, make] of PADDING_FORMS) {
    if (op === 'none' && !['p01', 'p05'].includes(row)) continue;
    const form = make(p);
    const file = `padding/${op}-${row}-${name}.js`;
    cases.push({ file, group: 'padding', op, row, expect: p.expect });
    write(file, plain({
      head: form.head,
      what: p.what,
      how,
      params: `{ publicKey, ${p.data} }`,
      inner: form.inner,
      body: `return ${form.fn ?? 'crypto.publicEncrypt'}({ key: publicKey, ${form.property ?? `padding: ${form.value}`} }, ${p.data});`,
    }));
  }
}
tables.push({
  group: 'padding',
  title: 'publicEncrypt, by how the padding is written',
  columns: [['pkcs1', 'PKCS #1 v1.5'], ['oaep', 'OAEP'], ['none', 'no padding']],
  rows: PADDING_FORMS.map(([row, how]) => [row, how]),
});

// ---------------------------------------------------------------------------
// What build tools do to a require, one thing at a time. Written by hand, with each
// helper cut to one line: cases/built/ has the real output of the tools.
// ---------------------------------------------------------------------------
const INTEROP = [
  ['i01', 'The control: the module in a variable, the call written plain', 'control', "const node_crypto_1 = require('node:crypto');", 'node_crypto_1.createSign'],
  ['i02', 'The call as TypeScript and esbuild write an import by name: (0, module.fn)(…)', 'indirect-call', "const node_crypto_1 = require('node:crypto');", '(0, node_crypto_1.createSign)'],
  ['i03', 'The module through __importStar, as TypeScript writes a namespace import', 'import-star', "const __importStar = (mod) => (mod && mod.__esModule ? mod : { ...mod, default: mod });\nconst crypto = __importStar(require('node:crypto'));", 'crypto.createSign'],
  ['i04', 'The module through __importDefault, as TypeScript writes a default import', 'import-default', "const __importDefault = (mod) => (mod && mod.__esModule ? mod : { default: mod });\nconst node_crypto_1 = __importDefault(require('node:crypto'));", 'node_crypto_1.default.createSign'],
  ['i05', 'The module through __toESM, as esbuild writes a namespace import', 'to-esm', "const __toESM = (mod) => ({ ...mod, default: mod });\nconst crypto = __toESM(require('node:crypto'), 1);", 'crypto.createSign'],
  ['i06', 'The module through _interopRequireDefault, as Babel writes a default import', 'interop-require-default', "function _interopRequireDefault(e) {\n  return e && e.__esModule ? e : { default: e };\n}\nconst _nodeCrypto = _interopRequireDefault(require('node:crypto'));", '_nodeCrypto.default.createSign'],
];
for (const [row, how, name, head, fn] of INTEROP) {
  const file = `interop/sig-${row}-${name}.js`;
  cases.push({ file, group: 'interop', op: 'sig', row, expect: USES.sig.expect });
  write(file, plain({ head, what: USES.sig.what, how, params: USES.sig.params, body: `return ${USES.sig.call(fn, {})};` }));
}
tables.push({ group: 'interop', title: 'What build tools do to a require, one thing at a time', columns: [['sig', 'sign']], rows: INTEROP.map(([row, how]) => [row, how]) });

// ---------------------------------------------------------------------------
// Code that names RSA and does not use it. A CBOM should list no RSA for these.
// ---------------------------------------------------------------------------
const NONE = { rsa: false };
const NEGATIVES = [
  ['n01', 'comment', 'The name is in a comment. The code only hashes', [
    CRYPTO,
    '',
    '// Fingerprint of a release. TODO: the old RSA-SHA256 signature of releases was removed in 2025.',
    'function run({ data }) {',
    "  return crypto.createHash('sha256').update(data).digest('hex');",
    '}',
  ]],
  ['n02', 'message', 'The name is in the text of an error. Nothing is signed', [
    '// Refuses a request that asks for the old signature.',
    "const MESSAGE = 'RSA-SHA256 signatures are no longer accepted';",
    '',
    'function run() {',
    '  return new Error(MESSAGE).message;',
    '}',
  ]],
  ['n03', 'refused-list', 'The names are in a list of what the code refuses. The token it accepts is ES256', [
    "const jwt = require('jsonwebtoken');",
    '',
    '// The RSA names are the ones this service stopped accepting.',
    "const REFUSED = ['RS256', 'RS384', 'RS512', 'PS256'];",
    '',
    'function run({ ecPublicKeyPem, ecToken }) {',
    '  const { alg } = jwt.decode(ecToken, { complete: true }).header;',
    "  if (REFUSED.includes(alg)) throw new Error('refused');",
    "  return jwt.verify(ecToken, ecPublicKeyPem, { algorithms: ['ES256'] });",
    '}',
  ]],
  ['n04', 'own-function', 'A function of the project has the name of the API. No library is imported', [
    '// Builds the signature block of an e-mail. It has nothing to do with cryptography.',
    'function createSign(team) {',
    "  return ['--', team, 'Sent by the release robot'].join('\\n');",
    '}',
    '',
    'function run() {',
    "  return createSign('RSA-SHA256 migration team');",
    '}',
  ]],
  ['n05', 'own-object', 'An object of the project is named crypto. It is not the module', [
    '// A registry of display names, kept under an unlucky name.',
    'const crypto = {',
    "  createSign: (label) => ({ label, shown: label.replace('-', ' with ') }),",
    '};',
    '',
    'function run() {',
    "  return crypto.createSign('RSA-SHA256').shown;",
    '}',
  ]],
  ['n06', 'ec-key', 'createSign with a digest name, and an EC key made in the same function', [
    CRYPTO,
    '',
    '// The key is P-256, so the signature is ECDSA.',
    'function run({ data }) {',
    "  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });",
    "  return { signature: crypto.createSign('sha256').update(data).sign(privateKey), publicKey };",
    '}',
  ]],
  ['n07', 'hs256', 'A token signed with HS256. RS256 is only in a comment', [
    "const jwt = require('jsonwebtoken');",
    '',
    '// RS256 was dropped when the key server went away. The token is signed with a shared secret.',
    'function run({ sharedSecret }) {',
    "  return jwt.sign({ sub: 'user-1' }, sharedSecret, { algorithm: 'HS256' });",
    '}',
  ]],
  ['n08', 'code-in-a-string', 'A call with RSA is inside a string: an example shown to users', [
    '// The text of a migration guide. The code below is shown, never run.',
    "const BEFORE = \"crypto.createSign('RSA-SHA256').update(data).sign(privateKey)\";",
    '',
    'function run() {',
    '  return `Replace this call: ${BEFORE}`;',
    '}',
  ]],
  ['n09', 'labels', 'The names are keys of a table of labels for a screen', [
    '// What the settings screen shows for each algorithm name.',
    "const LABELS = { RS256: 'RSA with SHA-256', PS256: 'RSA-PSS with SHA-256', ES256: 'ECDSA with P-256' };",
    '',
    'function run() {',
    '  return Object.keys(LABELS).map((name) => `${name}: ${LABELS[name]}`);',
    '}',
  ]],
  ['n10', 'ed25519', 'A key pair and a signature with Ed25519', [
    CRYPTO,
    '',
    '// Nothing here is RSA.',
    'function run({ data }) {',
    "  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');",
    '  return { signature: crypto.sign(null, data, privateKey), publicKey };',
    '}',
  ]],
  ['n11', 'allow-list', 'A list of accepted algorithms with no RSA in it. RS256 is in a comment', [
    "const { jwtVerify, importSPKI } = require('jose');",
    '',
    '// RS256 left this list in 2025.',
    "const ACCEPTED = ['ES256', 'EdDSA'];",
    '',
    'async function run({ ecPublicKeyPem, ecToken }) {',
    "  const key = await importSPKI(ecPublicKeyPem, 'ES256');",
    '  return (await jwtVerify(ecToken, key, { algorithms: ACCEPTED })).payload;',
    '}',
  ]],
  ['n12', 'old-name-in-a-variable', 'The name of a token algorithm sits in a variable, for a sentence. The token the code accepts is ES256', [
    "const jwt = require('jsonwebtoken');",
    '',
    '// What this service accepted before. Kept for a sentence in the answer.',
    "const previous = 'RS256';",
    '',
    'function run({ ecPublicKeyPem, ecToken }) {',
    "  const payload = jwt.verify(ecToken, ecPublicKeyPem, { algorithms: ['ES256'] });",
    '  return { payload, note: `tokens signed with ${previous} are refused` };',
    '}',
  ]],
  ['n13', 'default-of-another-function', 'The name is the default of a parameter of a function that writes a sentence. The token is signed with HS256', [
    "const jwt = require('jsonwebtoken');",
    '',
    '// Writes a sentence for the audit page. It signs nothing.',
    "function describe(algorithm = 'RS256') {",
    '  return `until 2025 the tokens were ${algorithm}`;',
    '}',
    '',
    'function run({ sharedSecret }) {',
    "  return { note: describe(), token: jwt.sign({ sub: 'user-1' }, sharedSecret, { algorithm: 'HS256' }) };",
    '}',
  ]],
  ['n14', 'old-name-no-library', 'The variable of n12 in a file that imports no library', [
    '// No library here: the name is only shown.',
    "const previous = 'RS256';",
    '',
    'function run() {',
    '  return `tokens used ${previous} until 2025`;',
    '}',
  ]],
  ['n15', 'signature-name-in-a-variable', 'The name of a signature sits in a variable, for a record. The code only hashes', [
    CRYPTO,
    '',
    '// Kept for the audit record. Nothing here signs.',
    "const previous = 'RSA-SHA256';",
    '',
    'function run({ data }) {',
    "  return { was: previous, digest: crypto.createHash('sha256').update(data).digest('hex') };",
    '}',
  ]],
  ['n16', 'refused-by-comparison', 'RS256 is refused by a comparison before the token is checked. The token the code accepts is ES256', [
    "const jwt = require('jsonwebtoken');",
    '',
    '// RS256 is refused before the token is checked. The only algorithm accepted is ES256.',
    'function run({ ecPublicKeyPem, ecToken }) {',
    '  const { alg } = jwt.decode(ecToken, { complete: true }).header;',
    "  if (alg === 'RS256') throw new Error('refused');",
    "  return jwt.verify(ecToken, ecPublicKeyPem, { algorithms: ['ES256'] });",
    '}',
  ]],
  ['n17', 'token-name-beside-a-hash', 'The name of a token algorithm sits in a variable of a file that imports node:crypto. The code only hashes', [
    CRYPTO,
    '',
    '// Kept for the audit record. Nothing here signs.',
    "const previous = 'RS256';",
    '',
    'function run({ data }) {',
    "  return { was: previous, digest: crypto.createHash('sha256').update(data).digest('hex') };",
    '}',
  ]],
];
for (const [row, name, how, lines] of NEGATIVES) {
  const file = `negative/${row}-${name}.js`;
  cases.push({ file, group: 'negative', op: row, row, expect: NONE, how });
  write(file, [...lines, '', 'module.exports = { run };'].join('\n'));
}

writeFileSync(join(HERE, 'manifest.json'), `${JSON.stringify({ grids, tables, cases })}\n`);
const byGroup = {};
for (const item of cases) byGroup[item.group] = (byGroup[item.group] ?? 0) + 1;
console.log(`${cases.length} cases written: ${Object.entries(byGroup).map(([group, count]) => `${group} ${count}`).join(', ')}`);
