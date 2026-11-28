// A trial of ours, not part of cdxgen. It reads the JavaScript files of a folder,
// finds each place where a private key is used, walks back to where that key gets
// its value, and adds one key entry per key to a CBOM the scanner already wrote.
// Each key entry points to the scanner's algorithm entries it can find at the same
// source locations: the call that made or loaded the key, and the calls that use it.
// With --peers it does the same for the other side's public key of a key agreement.
//
// It follows names inside one file only: a variable to its declaration, a call to a
// function of the same file. It never crosses to another file and runs nothing.
//
// usage: node key-entries.mjs SOURCE_DIR CBOM_IN CBOM_OUT [CASES_JSON] [--peers] [--origin-as-field]
import { randomUUID } from 'node:crypto';
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';

import { parse } from '@babel/parser';
import _traverse from '@babel/traverse';

const traverse = typeof _traverse === 'function' ? _traverse : _traverse.default;
const args = process.argv.slice(2);
const asField = args.includes('--origin-as-field');
const withPeers = args.includes('--peers');
const [sourceDir, cbomIn, cbomOut, casesPath] = args.filter((arg) => !arg.startsWith('--'));
const bom = JSON.parse(readFileSync(cbomIn, 'utf8'));
const expected = new Map(
  (casesPath ? JSON.parse(readFileSync(casesPath, 'utf8')) : []).map((item) => [item.file, item]),
);

// The scanner's algorithm entries, by the source location each one came from.
const algorithmAt = new Map();
const nameOf = new Map();
for (const component of bom.components ?? []) {
  if (component.cryptoProperties?.assetType !== 'algorithm') continue;
  const primitive = component.cryptoProperties.algorithmProperties?.primitive ?? 'no primitive';
  nameOf.set(component['bom-ref'], `${component.name} (${primitive})`);
  for (const property of component.properties ?? []) {
    if (property.name === 'cdx:crypto:sourceLocation') algorithmAt.set(property.value, component['bom-ref']);
  }
}

const at = (file, node) => `${file}:${node.loc.start.line}:${node.loc.start.column}`;
const last = (name) => name.split('.').pop();

function dotted(node) {
  if (node.type === 'Identifier') return node.name;
  if (node.type === 'MemberExpression' && !node.computed && node.property.type === 'Identifier') {
    const object = dotted(node.object);
    return object ? `${object}.${node.property.name}` : null;
  }
  return null;
}

// Where the value of an expression comes from. `state.lookups` counts every name
// that had to be looked up, `state.site` keeps the first call that makes a key.
function resolve(scope, node, state) {
  if (!node) return { origin: 'unknown', node: null };
  if (node.type === 'AwaitExpression') return resolve(scope, node.argument, state);
  if (node.type === 'StringLiteral') return { origin: 'source', node };
  if (node.type === 'TemplateLiteral' && node.expressions.length === 0) return { origin: 'source', node };
  if (node.type === 'MemberExpression') {
    if (dotted(node)?.startsWith('process.env.')) return { origin: 'environment', node };
    if (node.object.type === 'Identifier') return resolve(scope, node.object, state);
  }
  if (node.type === 'Identifier') {
    const binding = scope.getBinding(node.name);
    if (!binding || binding.path.isFunctionDeclaration()) return { origin: 'unknown', node };
    state.lookups += 1;
    if (binding.kind === 'param') return { origin: 'argument', node: binding.identifier };
    const init = binding.path.node.init;
    if (init?.type === 'CallExpression' && dotted(init.callee) === 'require') return { origin: 'other-file', node: init };
    return resolve(binding.path.scope, init, state);
  }
  if (node.type === 'CallExpression') {
    const name = dotted(node.callee) ?? '';
    const method = last(name);
    if (['generateKeyPairSync', 'generateKeyPair', 'generateKey', 'generateKeys'].includes(method)) {
      state.site ??= node;
      return { origin: 'generated', node };
    }
    if (method === 'readFileSync' || method === 'readFile') return { origin: 'file', node };
    if (name === 'fetch') return { origin: 'network', node };
    if (method === 'createPrivateKey' || method === 'createPublicKey') {
      state.site ??= node;
      return resolve(scope, node.arguments[0], state);
    }
    if (method === 'importKey') {
      state.site ??= node;
      return resolve(scope, node.arguments[1], state);
    }
    if (name === 'Buffer.from') return resolve(scope, node.arguments[0], state);
    if (['arrayBuffer', 'bytes', 'text'].includes(method) && node.callee.type === 'MemberExpression') {
      return resolve(scope, node.callee.object, state);
    }
    if (node.callee.type === 'Identifier') {
      const binding = scope.getBinding(node.callee.name);
      if (binding?.path.isFunctionDeclaration()) {
        state.lookups += 1;
        state.followedFunction = true;
        const returned = binding.path.node.body.body.find((statement) => statement.type === 'ReturnStatement');
        return resolve(binding.path.scope, returned?.argument, state);
      }
    }
  }
  return { origin: 'unknown', node };
}

function lifetimeOf(found, inFunction) {
  if (found.origin === 'generated') return inFunction(found.node) ? 'one call' : 'the process';
  if (['file', 'environment', 'source', 'other-file'].includes(found.origin)) return 'longer than the process';
  return 'not in the code';
}

const keys = new Map(); // private keys, by the call that makes or loads each one
const agreements = new Map(); // key agreements, by the call the scanner lists, or would list

function addKey(file, inFunction, state, found, use) {
  const site = state.site ?? use.node;
  const id = at(file, site);
  const key = keys.get(id) ?? {
    file,
    site,
    siteName: last(dotted(site.callee) ?? ''),
    found,
    lifetime: lifetimeOf(found, inFunction),
    state,
    uses: [],
  };
  key.uses.push(use);
  keys.set(id, key);
  return key;
}

function agreementAt(file, node, name) {
  const id = at(file, node);
  if (!agreements.has(id)) agreements.set(id, { file, node, name });
  return agreements.get(id);
}

function peerOf(scope, expression, inFunction) {
  if (!expression) return undefined;
  const state = { lookups: 0 };
  const found = resolve(scope, expression, state);
  return { found, state, lifetime: lifetimeOf(found, inFunction) };
}

const property = (object, name) =>
  object?.type === 'ObjectExpression'
    ? object.properties.find((item) => item.type === 'ObjectProperty' && item.key.name === name)?.value
    : undefined;

for (const file of readdirSync(sourceDir).filter((name) => name.endsWith('.js')).sort()) {
  const ast = parse(readFileSync(`${sourceDir}/${file}`, 'utf8'), { sourceType: 'unambiguous' });
  const functions = [];
  traverse(ast, {
    Function(path) {
      functions.push([path.node.start, path.node.end]);
    },
  });
  const inFunction = (node) => functions.some(([start, end]) => node.start >= start && node.end <= end);
  traverse(ast, {
    CallExpression(path) {
      const { node } = path;
      const name = dotted(node.callee);
      if (!name) return;
      const method = last(name);
      if (['generateKeys', 'setPrivateKey', 'computeSecret'].includes(method)) {
        // A key agreement object: the algorithm is in the call that made the object.
        if (node.callee.object.type !== 'Identifier') return;
        const made = path.scope.getBinding(node.callee.object.name)?.path.node.init;
        if (made?.type !== 'CallExpression' || last(dotted(made.callee) ?? '') !== 'createECDH') return;
        const agreement = agreementAt(file, made, 'createECDH');
        if (method === 'computeSecret') {
          agreement.peer = peerOf(path.scope, node.arguments[0], inFunction);
          return;
        }
        const state = { lookups: 0, site: node };
        const found = method === 'generateKeys' ? { origin: 'generated', node } : resolve(path.scope, node.arguments[0], state);
        agreement.local = addKey(file, inFunction, state, found, { node: made, name: 'createECDH' });
        return;
      }
      let keyExpression;
      let peerExpression;
      if (method === 'diffieHellman') {
        keyExpression = property(node.arguments[0], 'privateKey');
        peerExpression = property(node.arguments[0], 'publicKey');
      } else if (name === 'jwt.sign') {
        keyExpression = node.arguments[1];
      } else if (name === 'crypto.sign') {
        keyExpression = node.arguments[2];
      } else if (method === 'deriveBits') {
        keyExpression = node.arguments[1];
        peerExpression = property(node.arguments[0], 'public');
      } else if (method === 'decapsulate') {
        keyExpression = node.arguments[0];
      }
      if (!keyExpression) return;
      const state = { lookups: 0 };
      const found = resolve(path.scope, keyExpression, state);
      const key = addKey(file, inFunction, state, found, { node, name: method === 'sign' ? name : method });
      if (method === 'diffieHellman' || method === 'deriveBits') {
        const agreement = agreementAt(file, node, method);
        agreement.local = key;
        agreement.peer = peerOf(path.scope, peerExpression, inFunction);
      }
    },
  });
}

const table = (header, rows) => {
  console.log(header.join('\t'));
  for (const row of rows) console.log(row.join('\t'));
};
const where = (file, found) => (found.node ? at(file, found.node) : 'unknown');
const short = (location) => location.split(':').slice(1).join(':');

function keyEntry({ name, type, location, links, origin, originAt, lifetime, lookups, occurrence }) {
  const material = { type };
  if (links.length > 0) material.relatedCryptographicAssets = links.map((ref) => ({ type: 'algorithm', ref }));
  if (asField) material.origin = origin;
  return {
    type: 'cryptographic-asset',
    name: `${name}@${location}`,
    'bom-ref': `crypto/key/${name}@${location}`,
    cryptoProperties: { assetType: 'related-crypto-material', relatedCryptoMaterialProperties: material },
    evidence: { occurrences: [occurrence] },
    properties: [
      { name: 'lab:crypto:keyOrigin', value: origin },
      { name: 'lab:crypto:keyOriginAt', value: originAt },
      { name: 'lab:crypto:keyLifetime', value: lifetime },
      { name: 'lab:crypto:lookups', value: String(lookups) },
      { name: 'cdx:crypto:sourceLocation', value: location },
    ],
  };
}

const components = [];
const rows = [];
for (const [id, key] of keys) {
  const links = new Set();
  if (algorithmAt.has(id)) links.add(algorithmAt.get(id));
  for (const use of key.uses) {
    const entry = algorithmAt.get(at(key.file, use.node));
    if (entry) links.add(entry);
  }
  const originAt = where(key.file, key.found);
  components.push(
    keyEntry({
      name: 'private-key',
      type: 'private-key',
      location: id,
      links: [...links],
      origin: key.found.origin,
      originAt,
      lifetime: key.lifetime,
      lookups: key.state.lookups,
      occurrence: { location: key.file, line: key.site.loc.start.line, offset: key.site.loc.start.column, symbol: key.siteName },
    }),
  );
  const want = expected.get(key.file);
  rows.push([
    key.file,
    `${key.siteName} ${short(id)}`,
    key.found.origin,
    short(originAt),
    `${key.state.lookups}${key.state.followedFunction ? ' (one is a function)' : ''}`,
    key.lifetime,
    [...links].map((ref) => nameOf.get(ref)).join(' + ') || 'nothing',
    want ? `${want.origin} | ${want.lifetime}` : '',
  ]);
}
table(['file', 'key made or loaded at', 'origin', 'origin at', 'names looked up', 'lifetime', 'points to', 'what the file does'], rows);
const missed = [...expected.keys()].filter((file) => ![...keys.values()].some((key) => key.file === file));
if (missed.length > 0) console.log(`no key found in: ${missed.join(', ')}`);

if (withPeers) {
  const word = (lifetime) => ({ 'one call': 'ephemeral', 'not in the code': 'unknown' })[lifetime] ?? 'static';
  const pairs = [];
  for (const [id, agreement] of agreements) {
    const { local, peer } = agreement;
    if (peer) {
      const originAt = where(agreement.file, peer.found);
      components.push(
        keyEntry({
          name: 'peer-public-key',
          type: 'public-key',
          location: id,
          links: algorithmAt.has(id) ? [algorithmAt.get(id)] : [],
          origin: peer.found.origin,
          originAt,
          lifetime: peer.lifetime,
          lookups: peer.state.lookups,
          occurrence: { location: agreement.file, line: agreement.node.loc.start.line, offset: agreement.node.loc.start.column, symbol: agreement.name },
        }),
      );
    }
    pairs.push([
      agreement.file,
      `${agreement.name} ${short(id)}`,
      local ? `${local.found.origin}, ${local.lifetime}` : 'no key found',
      peer ? `${peer.found.origin}, ${peer.lifetime}` : 'no key found',
      `${local ? word(local.lifetime) : 'unknown'}-${peer ? word(peer.lifetime) : 'unknown'}`,
    ]);
  }
  console.log('');
  table(['file', 'agreement at', 'this side', 'other side', 'shape'], pairs);
}

const serial = `urn:uuid:${randomUUID()}`;
const out = JSON.parse(JSON.stringify(bom).replaceAll(bom.serialNumber, serial));
out.components = [...(out.components ?? []), ...components];
writeFileSync(cbomOut, `${JSON.stringify(out, null, 2)}\n`);
console.log(`${components.length} key entries added to the ${bom.components?.length ?? 0} components of the scanner; written to ${cbomOut}`);
