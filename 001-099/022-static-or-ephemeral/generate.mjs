// Writes the grid: every way a key gets its value (9) x what happens to it
// after (6) x how often the code that makes or fetches it runs (2) x two kinds
// of key (an AES-256-GCM data key and an X25519 key-agreement private key),
// 216 files in cases/, plus the shared modules in cases/lib/, the controls in
// cases/controls/ and manifest.json, one record per file.
//
// Every file makes its key, does something with it, and exports
// main(messages[, supply]), which performs one operation per message (an
// encryption, or a key agreement with one peer). Who calls main, and with how
// many messages at a time, is outside the file: oracle.mjs calls it both ways.
// What each operation used is measured there, not read from this script.
//
// Run it from this folder: node generate.mjs
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

const HERE = dirname(new URL(import.meta.url).pathname);
const CASES = join(HERE, 'cases');

// How the key gets its value. `input` is the fact a reader of the source can
// prove about the value the making call gives: new on every run of the call
// (fresh), the same on every run (stored), made at most once by construction
// (once), or decided by a caller outside the file (caller).
const ORIGINS = [
  { id: 'generated', label: 'Generated in a function', input: 'fresh' },
  { id: 'module', label: 'Generated when the module loads', input: 'once' },
  { id: 'lazy', label: 'Generated on first use, then kept (memoized as a promise)', input: 'once' },
  { id: 'derived-fresh', label: 'Derived (HKDF) with a new random salt', input: 'fresh' },
  { id: 'derived-fixed', label: 'Derived (HKDF) with a fixed salt', input: 'stored' },
  { id: 'unwrapped', label: 'Unwrapped (AES-KW) from a file', input: 'stored' },
  { id: 'file', label: 'Read from a file', input: 'stored' },
  { id: 'environment', label: 'Read from an environment variable', input: 'stored' },
  { id: 'parameter', label: 'Bytes passed in by the caller', input: 'caller' },
];

// What happens to the key after it is made.
const FLOWS = [
  { id: 'dropped', label: 'Used, then dropped (a local variable)' },
  { id: 'module-variable', label: 'Stored in a module variable' },
  { id: 'returned', label: 'Returned to the caller' },
  { id: 'map', label: 'Cached in a Map' },
  { id: 'closure', label: 'Kept in a closure' },
  { id: 'other-module', label: 'Handed to another module' },
];

// How often the code that makes or fetches the key runs: once for each
// operation, or once for each call of main, whatever number of messages that
// call brings.
const CADENCES = [
  { id: 'each', label: 'Once per operation' },
  { id: 'once', label: 'Once per call of main' },
];

const KINDS = {
  aes: {
    label: 'AES-256-GCM data key, one encryption per message',
    material: 'secret-key',
    loopVar: 'message',
    op: 'seal',
    opDefinition: [
      'async function seal(key, message) {',
      '  const iv = crypto.getRandomValues(new Uint8Array(12));',
      "  return crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, message);",
      '}',
    ],
    vault: 'vault-aes.mjs',
    vaultUse: 'sealWithKept',
    generate:
      "crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt'])",
    make: {
      generated:
        "await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt'])",
      'derived-fresh':
        "await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: crypto.getRandomValues(new Uint8Array(16)), info }, master, { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt'])",
      'derived-fixed':
        "await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info }, master, { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt'])",
      unwrapped:
        "await crypto.subtle.unwrapKey('raw', readFileSync('fixtures/data-key.wrapped'), kek, 'AES-KW', { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt'])",
      file: "await crypto.subtle.importKey('raw', readFileSync('fixtures/data-key.bin'), { name: 'AES-GCM' }, true, ['encrypt', 'decrypt'])",
      environment:
        "await crypto.subtle.importKey('raw', Buffer.from(process.env.DATA_KEY, 'base64'), { name: 'AES-GCM' }, true, ['encrypt', 'decrypt'])",
      parameter:
        "await crypto.subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, true, ['encrypt', 'decrypt'])",
      module: 'moduleKey',
      lazy: 'await lazyKey()',
    },
    moduleKey: [
      "const moduleKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);",
    ],
    lazyKey: [
      'let pending;',
      '',
      'function lazyKey() {',
      "  pending ??= crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);",
      '  return pending;',
      '}',
    ],
    derivedSetup: [],
    masterUsage: 'deriveKey',
  },
  x25519: {
    label: 'X25519 private key, one key agreement per peer',
    material: 'private-key',
    loopVar: 'peer',
    op: 'agree',
    opDefinition: [
      'async function agree(key, peer) {',
      "  return crypto.subtle.deriveBits({ name: 'X25519', public: peer }, key, 256);",
      '}',
    ],
    vault: 'vault-x25519.mjs',
    vaultUse: 'agreeWithKept',
    generate: "crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits'])",
    make: {
      generated:
        "(await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits'])).privateKey",
      'derived-fresh':
        "await crypto.subtle.importKey('pkcs8', pkcs8(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: crypto.getRandomValues(new Uint8Array(16)), info }, master, 256)), { name: 'X25519' }, true, ['deriveBits'])",
      'derived-fixed':
        "await crypto.subtle.importKey('pkcs8', pkcs8(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, master, 256)), { name: 'X25519' }, true, ['deriveBits'])",
      unwrapped:
        "await crypto.subtle.unwrapKey('pkcs8', readFileSync('fixtures/agreement-key.wrapped'), kek, 'AES-KW', { name: 'X25519' }, true, ['deriveBits'])",
      file: "await crypto.subtle.importKey('pkcs8', readFileSync('fixtures/agreement-key.p8'), { name: 'X25519' }, true, ['deriveBits'])",
      environment:
        "await crypto.subtle.importKey('pkcs8', Buffer.from(process.env.AGREEMENT_KEY, 'base64'), { name: 'X25519' }, true, ['deriveBits'])",
      parameter:
        "await crypto.subtle.importKey('pkcs8', keyBytes, { name: 'X25519' }, true, ['deriveBits'])",
      module: 'moduleKey',
      lazy: 'await lazyKey()',
    },
    moduleKey: [
      "const { privateKey: moduleKey } = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);",
    ],
    lazyKey: [
      'let pending;',
      '',
      'async function lazyKey() {',
      "  pending ??= crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);",
      '  return (await pending).privateKey;',
      '}',
    ],
    // An X25519 private key in PKCS #8 is these 16 bytes and the 32 of the key.
    derivedSetup: [
      'const PKCS8_X25519 = Uint8Array.from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20]);',
      '',
      'function pkcs8(bits) {',
      '  const der = new Uint8Array(48);',
      '  der.set(PKCS8_X25519);',
      '  der.set(new Uint8Array(bits), 16);',
      '  return der;',
      '}',
    ],
    masterUsage: 'deriveBits',
  },
};

// The body of a file for one flow and cadence. `make` is the expression that
// makes or fetches the key; `p` is true when that expression reads `keyBytes`,
// a parameter the caller fills.
function flowBody(kind, flow, cadence, make, p) {
  const k = KINDS[kind];
  const v = k.loopVar;
  const use = (key) => `${k.op}(${key}, ${v})`;
  const param = p ? 'keyBytes' : '';
  const paramAfter = p ? ', keyBytes' : '';
  const arg = p ? 'supply()' : '';
  const argAfter = p ? ', supply()' : '';
  const mainParams = p ? 'messages, supply' : 'messages';
  const loop = (lines) => [
    `  for (const ${v} of messages) {`,
    ...lines.map((line) => `    ${line}`),
    '  }',
  ];
  const main = (lines) => [`export async function main(${mainParams}) {`, ...lines, '}'];
  switch (`${flow}/${cadence}`) {
    case 'dropped/each':
      return [
        `async function send(${v}${paramAfter}) {`,
        `  const key = ${make};`,
        `  return ${use('key')};`,
        '}',
        '',
        ...main(loop([`await send(${v}${argAfter});`])),
      ];
    case 'dropped/once':
      return [
        `async function sendAll(messages${paramAfter}) {`,
        `  const key = ${make};`,
        ...loop([`await ${use('key')};`]),
        '}',
        '',
        ...main([`  await sendAll(messages${argAfter});`]),
      ];
    case 'module-variable/each':
      return [
        'let current;',
        '',
        `async function send(${v}${paramAfter}) {`,
        `  current = ${make};`,
        `  return ${use('current')};`,
        '}',
        '',
        ...main(loop([`await send(${v}${argAfter});`])),
      ];
    case 'module-variable/once':
      return [
        'let current;',
        '',
        `async function setUp(${param}) {`,
        `  current = ${make};`,
        '}',
        '',
        `async function send(${v}) {`,
        `  return ${use('current')};`,
        '}',
        '',
        ...main([`  await setUp(${arg});`, ...loop([`await send(${v});`])]),
      ];
    case 'returned/each':
      return [
        `async function newKey(${param}) {`,
        `  return ${make};`,
        '}',
        '',
        ...main(loop([`const key = await newKey(${arg});`, `await ${use('key')};`])),
      ];
    case 'returned/once':
      return [
        `async function newKey(${param}) {`,
        `  return ${make};`,
        '}',
        '',
        ...main([`  const key = await newKey(${arg});`, ...loop([`await ${use('key')};`])]),
      ];
    case 'map/each':
    case 'map/once': {
      const head = [
        'const keys = new Map();',
        '',
        `async function keyFor(name${paramAfter}) {`,
        '  if (!keys.has(name)) {',
        `    keys.set(name, ${make});`,
        '  }',
        '  return keys.get(name);',
        '}',
        '',
      ];
      if (cadence === 'each') {
        // One entry per message. The name counts messages in the module, not
        // in the call, so it does not repeat when main is called again.
        return [
          'const keys = new Map();',
          'let sent = 0;',
          '',
          ...head.slice(2),
          ...main(loop(['sent += 1;', `await ${use(`await keyFor(\`${v}-\${sent}\`${argAfter})`)};`])),
        ];
      }
      return [...head, ...main(loop([`await ${use(`await keyFor('tenant'${argAfter})`)};`]))];
    }
    case 'closure/each':
    case 'closure/once': {
      const head = [
        `async function makeUser(${param}) {`,
        `  const key = ${make};`,
        `  return (${v}) => ${use('key')};`,
        '}',
        '',
      ];
      if (cadence === 'each') {
        return [
          ...head,
          ...main(loop([`const useKey = await makeUser(${arg});`, `await useKey(${v});`])),
        ];
      }
      return [
        ...head,
        ...main([`  const useKey = await makeUser(${arg});`, ...loop([`await useKey(${v});`])]),
      ];
    }
    case 'other-module/each':
      return [
        `async function store(${param}) {`,
        `  keep(${make});`,
        '}',
        '',
        ...main(loop([`await store(${arg});`, `await ${k.vaultUse}(${v});`])),
      ];
    case 'other-module/once':
      return [
        `async function store(${param}) {`,
        `  keep(${make});`,
        '}',
        '',
        ...main([`  await store(${arg});`, ...loop([`await ${k.vaultUse}(${v});`])]),
      ];
    default:
      throw new Error(`no template for ${flow}/${cadence}`);
  }
}

function caseFile(kind, origin, flow, cadence) {
  const k = KINDS[kind];
  const make = k.make[origin.id];
  const reads = ['derived-fresh', 'derived-fixed', 'unwrapped', 'file'].includes(origin.id);
  const lines = [];
  if (reads) {
    lines.push("import { readFileSync } from 'node:fs';");
  }
  if (flow.id === 'other-module') {
    lines.push(`import { keep, ${k.vaultUse} } from '../../lib/${k.vault}';`);
  }
  if (lines.length) {
    lines.push('');
  }
  if (origin.id.startsWith('derived')) {
    lines.push(
      `const master = await crypto.subtle.importKey('raw', readFileSync('fixtures/master.bin'), 'HKDF', false, ['${k.masterUsage}']);`,
      "const info = new TextEncoder().encode('data protection');",
    );
    if (origin.id === 'derived-fixed') {
      lines.push("const salt = new TextEncoder().encode('app salt v1');");
    }
    lines.push('');
    if (k.derivedSetup.length) {
      lines.push(...k.derivedSetup, '');
    }
  }
  if (origin.id === 'unwrapped') {
    lines.push(
      "const kek = await crypto.subtle.importKey('raw', readFileSync('fixtures/kek.bin'), 'AES-KW', false, ['unwrapKey']);",
      '',
    );
  }
  if (origin.id === 'module') {
    lines.push(...k.moduleKey, '');
  }
  if (origin.id === 'lazy') {
    lines.push(...k.lazyKey, '');
  }
  if (flow.id !== 'other-module') {
    lines.push(...k.opDefinition, '');
  }
  lines.push(...flowBody(kind, flow.id, cadence.id, make, origin.id === 'parameter'));
  const text = `${lines.join('\n')}\n`;
  // The line of the call that makes the key: where a source reader puts the
  // key entry, and where the scores look for it.
  const site =
    origin.id === 'module'
      ? k.moduleKey[0]
      : origin.id === 'lazy'
        ? k.lazyKey.find((line) => line.includes('generateKey'))
        : make;
  const callText = site.slice(site.indexOf('crypto.subtle.'));
  const callName = callText.slice(0, callText.indexOf('('));
  const index = text.split('\n').findIndex((line) => line.includes(callText));
  if (index < 0) {
    throw new Error(`no site line in ${kind}/${origin.id}/${flow.id}-${cadence.id}`);
  }
  const lineText = text.split('\n')[index];
  return { text, siteLine: index + 1, siteColumn: lineText.indexOf(callName), siteCall: callName };
}

// What a reader of the function that makes the key can see about its use:
// the key stays in that function and serves one operation, stays there and
// serves a loop, or leaves it (stored outside, returned, captured, handed on).
function useInFunction(flow, cadence) {
  if (flow === 'dropped') {
    return cadence === 'each' ? 'local-single' : 'local-loop';
  }
  return 'leaves';
}

// Where the key is once the operation that used it is over: gone with its
// local variable, handed back (returned to a caller or captured by a function
// the caller holds, so it goes when the caller lets go), or retained in
// something that outlives the call (a module variable, a Map, another module).
function afterUse(flow) {
  if (flow === 'dropped') {
    return 'dropped';
  }
  return flow === 'returned' || flow === 'closure' ? 'handed back' : 'retained';
}

// "Stored or returned", for the caveat of the discussion: every flow but
// "dropped", and the two origins whose key lives in a module binding whatever
// the flow does (made when the module loads, or memoized).
function storedOrReturned(origin, flow) {
  return flow !== 'dropped' || origin === 'module' || origin === 'lazy';
}

const LIB = {
  'vault-aes.mjs': [
    'let kept;',
    '',
    'export function keep(key) {',
    '  kept = key;',
    '}',
    '',
    'export async function sealWithKept(message) {',
    '  const iv = crypto.getRandomValues(new Uint8Array(12));',
    "  return crypto.subtle.encrypt({ name: 'AES-GCM', iv }, kept, message);",
    '}',
  ],
  'vault-x25519.mjs': [
    'let kept;',
    '',
    'export function keep(key) {',
    '  kept = key;',
    '}',
    '',
    'export async function agreeWithKept(peer) {',
    "  return crypto.subtle.deriveBits({ name: 'X25519', public: peer }, kept, 256);",
    '}',
  ],
  // What the scripts of controls/ work on: eight messages, eight peers.
  'inputs.mjs': [
    'export const messages = Array.from({ length: 8 }, (_, index) => new TextEncoder().encode(`message ${index}`));',
    '',
    'export const peers = [];',
    'for (let index = 0; index < 8; index++) {',
    "  const { publicKey } = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);",
    '  peers.push(publicKey);',
    '}',
  ],
};

// Outside the grid. Two placements a scope label reads as module, with
// opposite lifetimes, written as scripts (the loop at the top level of the
// file); the lazy key of the grid memoized three other ways; two files that
// check the oracle itself (a key replaced every four operations, and the same
// bytes imported as a new key object for every operation); and a file with no
// key at all. expectAtOnce is what a control gives when the eight calls of
// main are made at once, where that differs: a memo that awaits between its
// check and its assignment makes one key per call that arrives before the
// first key does.
const CONTROLS = [
  {
    id: 'aes-script-loop',
    kind: 'aes',
    label: 'Script: a new key inside a loop at the top level of the module',
    expect: 'ephemeral',
    lines: [
      "import { messages } from '../lib/inputs.mjs';",
      '',
      'for (const message of messages) {',
      "  const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);",
      '  const iv = crypto.getRandomValues(new Uint8Array(12));',
      "  await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, message);",
      '}',
    ],
  },
  {
    id: 'aes-script-once',
    kind: 'aes',
    label: 'Script: one key at the top level, before the loop',
    expect: 'static',
    lines: [
      "import { messages } from '../lib/inputs.mjs';",
      '',
      "const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);",
      'for (const message of messages) {',
      '  const iv = crypto.getRandomValues(new Uint8Array(12));',
      "  await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, message);",
      '}',
    ],
  },
  {
    id: 'x25519-script-loop',
    kind: 'x25519',
    label: 'Script: a new key pair inside a loop at the top level of the module',
    expect: 'ephemeral',
    lines: [
      "import { peers } from '../lib/inputs.mjs';",
      '',
      'for (const peer of peers) {',
      "  const { privateKey } = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);",
      "  await crypto.subtle.deriveBits({ name: 'X25519', public: peer }, privateKey, 256);",
      '}',
    ],
  },
  {
    id: 'x25519-script-once',
    kind: 'x25519',
    label: 'Script: one key pair at the top level, before the loop',
    expect: 'static',
    lines: [
      "import { peers } from '../lib/inputs.mjs';",
      '',
      "const { privateKey } = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);",
      'for (const peer of peers) {',
      "  await crypto.subtle.deriveBits({ name: 'X25519', public: peer }, privateKey, 256);",
      '}',
    ],
  },
  // The grid memoizes with `pending ??= ...`. The same lazy key written three
  // other ways, to tell the lifetime from the syntax.
  {
    id: 'aes-lazy-if',
    kind: 'aes',
    label: 'Lazy key, memoized with if (!cached) cached = await ...',
    expect: 'static',
    expectAtOnce: 'ephemeral',
    lines: [
      'let cached;',
      '',
      'async function lazyKey() {',
      '  if (!cached) {',
      "    cached = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);",
      '  }',
      '  return cached;',
      '}',
      '',
      ...KINDS.aes.opDefinition,
      '',
      'export async function main(messages) {',
      '  for (const message of messages) {',
      '    await seal(await lazyKey(), message);',
      '  }',
      '}',
    ],
  },
  {
    id: 'aes-lazy-if-promise',
    kind: 'aes',
    label: 'Lazy key, memoized as a promise with if (!pending) pending = ...',
    expect: 'static',
    lines: [
      'let pending;',
      '',
      'function lazyKey() {',
      '  if (!pending) {',
      "    pending = crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);",
      '  }',
      '  return pending;',
      '}',
      '',
      ...KINDS.aes.opDefinition,
      '',
      'export async function main(messages) {',
      '  for (const message of messages) {',
      '    await seal(await lazyKey(), message);',
      '  }',
      '}',
    ],
  },
  {
    id: 'aes-lazy-or-assign',
    kind: 'aes',
    label: 'Lazy key, memoized with cached ||= await ...',
    expect: 'static',
    expectAtOnce: 'ephemeral',
    lines: [
      'let cached;',
      '',
      'async function lazyKey() {',
      "  cached ||= await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);",
      '  return cached;',
      '}',
      '',
      ...KINDS.aes.opDefinition,
      '',
      'export async function main(messages) {',
      '  for (const message of messages) {',
      '    await seal(await lazyKey(), message);',
      '  }',
      '}',
    ],
  },
  {
    id: 'x25519-lazy-if',
    kind: 'x25519',
    label: 'Lazy key pair, memoized with if (!cached) cached = (await ...).privateKey',
    expect: 'static',
    expectAtOnce: 'ephemeral',
    lines: [
      'let cached;',
      '',
      'async function lazyKey() {',
      '  if (!cached) {',
      "    cached = (await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits'])).privateKey;",
      '  }',
      '  return cached;',
      '}',
      '',
      ...KINDS.x25519.opDefinition,
      '',
      'export async function main(messages) {',
      '  for (const peer of messages) {',
      '    await agree(await lazyKey(), peer);',
      '  }',
      '}',
    ],
  },
  {
    id: 'aes-rotate-every-4',
    kind: 'aes',
    label: 'Oracle check: a new key every four operations',
    expect: '2 keys for 8 operations',
    expectAtOnce: 'ephemeral',
    lines: [
      'let current;',
      'let uses = 0;',
      '',
      ...KINDS.aes.opDefinition,
      '',
      'async function send(message) {',
      '  if (uses % 4 === 0) {',
      "    current = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);",
      '  }',
      '  uses += 1;',
      '  return seal(current, message);',
      '}',
      '',
      'export async function main(messages) {',
      '  for (const message of messages) {',
      '    await send(message);',
      '  }',
      '}',
    ],
  },
  {
    id: 'aes-same-bytes-new-object',
    kind: 'aes',
    label: 'Oracle check: the same bytes imported as a new key object for every operation',
    expect: 'static',
    lines: [
      'const bytes = crypto.getRandomValues(new Uint8Array(32));',
      '',
      ...KINDS.aes.opDefinition,
      '',
      'export async function main(messages) {',
      '  for (const message of messages) {',
      "    const key = await crypto.subtle.importKey('raw', bytes, { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']);",
      '    await seal(key, message);',
      '  }',
      '}',
    ],
  },
  {
    id: 'no-key',
    kind: 'none',
    label: 'No key: a digest of each message',
    expect: 'no operation',
    lines: [
      "import { messages } from '../lib/inputs.mjs';",
      '',
      'for (const message of messages) {',
      "  await crypto.subtle.digest('SHA-256', message);",
      '}',
    ],
  },
];

rmSync(CASES, { recursive: true, force: true });
const manifest = { operations: 8, origins: ORIGINS, flows: FLOWS, cadences: CADENCES, kinds: {}, cases: [], controls: [] };
for (const [kind, k] of Object.entries(KINDS)) {
  manifest.kinds[kind] = { label: k.label, material: k.material };
  for (const origin of ORIGINS) {
    for (const flow of FLOWS) {
      for (const cadence of CADENCES) {
        const file = `${kind}/${origin.id}/${flow.id}-${cadence.id}.mjs`;
        const written = caseFile(kind, origin, flow, cadence);
        mkdirSync(dirname(join(CASES, file)), { recursive: true });
        writeFileSync(join(CASES, file), written.text);
        manifest.cases.push({
          id: `${kind}/${origin.id}/${flow.id}-${cadence.id}`,
          file,
          kind,
          origin: origin.id,
          flow: flow.id,
          cadence: cadence.id,
          siteLine: written.siteLine,
          siteColumn: written.siteColumn,
          siteCall: written.siteCall,
          input: origin.input,
          useInFunction: useInFunction(flow.id, cadence.id),
          afterUse: afterUse(flow.id),
          storedOrReturned: storedOrReturned(origin.id, flow.id),
        });
      }
    }
  }
}
mkdirSync(join(CASES, 'lib'), { recursive: true });
for (const [name, lines] of Object.entries(LIB)) {
  writeFileSync(join(CASES, 'lib', name), `${lines.join('\n')}\n`);
}
mkdirSync(join(CASES, 'controls'), { recursive: true });
for (const control of CONTROLS) {
  const file = `controls/${control.id}.mjs`;
  const text = `${control.lines.join('\n')}\n`;
  writeFileSync(join(CASES, file), text);
  const index = control.lines.findIndex((line) => /generateKey|importKey/.test(line));
  manifest.controls.push({
    id: control.id,
    file,
    kind: control.kind,
    label: control.label,
    expect: control.expect,
    ...(control.expectAtOnce ? { expectAtOnce: control.expectAtOnce } : {}),
    siteLine: index >= 0 ? index + 1 : null,
  });
}
writeFileSync(join(HERE, 'manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`);
// One digest over every file written, path and content, so a run can show it
// wrote the same files as the ones in the repository.
const written = [
  ...manifest.cases.map((c) => c.file),
  ...manifest.controls.map((c) => c.file),
  ...Object.keys(LIB).map((name) => `lib/${name}`),
].sort();
const hash = createHash('sha256');
for (const file of written) {
  hash.update(`${file}\n`).update(readFileSync(join(CASES, file)));
}
hash.update(readFileSync(join(HERE, 'manifest.json')));
console.log(`${manifest.cases.length} cases, ${manifest.controls.length} controls, ${Object.keys(LIB).length} shared modules`);
console.log(`sha256 of the files and manifest.json: ${hash.digest('hex')}`);
