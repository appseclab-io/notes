// Runs every case of manifest.json and manifest-files.json once, and checks with
// code of our own that the case did what the list says: that the key it made is of
// the parameter set named there, and that the TLS handshake used the group named
// there. A case that does not pass is not a case: the scanner is asked only about
// code that runs, and a file that runs another level than its line of the list
// says fails the lab.
//
// What a key is, is read three ways: what Node.js calls it, the object identifier
// and the size of the public key in its bytes, and the size of what the key
// produces (a ciphertext for ML-KEM, a signature for ML-DSA), against the tables
// of facts.mjs. What a handshake used is read from the wire: the ServerHello
// travels in the clear, and names the group.
//
// Run it from this folder: node oracle.mjs [--tls-defaults]
// With --tls-defaults it also prints what a TLS handshake of this Node.js does when
// one end names no group.
// Keys are made here and never written to disk.
import crypto from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import net from 'node:net';
import { dirname, join } from 'node:path';
import tls from 'node:tls';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { certificate, EXTENSIONS, fromPem, readSpki } from './der.mjs';
import { SETS, TLS_GROUPS } from './facts.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const cases = [];
for (const name of ['manifest.json', 'manifest-files.json']) {
  if (existsSync(join(HERE, name))) cases.push(...JSON.parse(readFileSync(join(HERE, name), 'utf8')).cases);
}

const data = Buffer.from('a release to sign');
const kem = crypto.generateKeyPairSync('ml-kem-768');
const dsa = crypto.generateKeyPairSync('ml-dsa-65');
// The key and the certificate of the TLS servers: P-256, so that the only ML-KEM
// in a handshake is in the key exchange.
const server = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const serverCertificate = certificate({
  subject: 'localhost',
  issuer: 'localhost',
  subjectKey: server.publicKey,
  issuerKey: server.privateKey,
  signature: { oid: '1.2.840.10045.4.3.2', digest: 'sha256' },
  extensions: [EXTENSIONS.authority, EXTENSIONS.localhost],
});
const identity = { key: server.privateKey.export({ type: 'pkcs8', format: 'pem' }), cert: serverCertificate };
const input = {
  data,
  requested: 'ml-kem-1024',
  requestedSignature: 'ml-dsa-87',
  requestedGroup: 'SecP384r1MLKEM1024',
  kemPublicKey: kem.publicKey,
  dsaPublicKey: dsa.publicKey,
  dsaPrivateKey: dsa.privateKey,
  dsaSignature: crypto.sign(null, data, dsa.privateKey),
  ...identity,
  ca: serverCertificate,
};

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------
const spkiIs = (der, set) => {
  const read = readSpki(Buffer.from(der));
  return read.oid === SETS[set].oid && read.keyBytes === SETS[set].publicKey;
};
function pairIs(pair, set) {
  const facts = SETS[set];
  if (pair.publicKey.asymmetricKeyType !== set || pair.privateKey.asymmetricKeyType !== set) return false;
  if (!spkiIs(pair.publicKey.export({ type: 'spki', format: 'der' }), set)) return false;
  if (facts.family === 'ML-KEM') {
    const { sharedKey, ciphertext } = crypto.encapsulate(pair.publicKey);
    return ciphertext.length === facts.ciphertext && crypto.decapsulate(pair.privateKey, ciphertext).equals(sharedKey);
  }
  const signature = crypto.sign(null, data, pair.privateKey);
  return signature.length === facts.signature && crypto.verify(null, data, pair.publicKey, signature);
}
async function webPairIs(pair, set) {
  const facts = SETS[set];
  const name = set.toUpperCase();
  if (pair.publicKey.algorithm.name !== name || pair.privateKey.algorithm.name !== name) return false;
  if (!spkiIs(await crypto.subtle.exportKey('spki', pair.publicKey), set)) return false;
  if (facts.family === 'ML-KEM') {
    const { sharedKey, ciphertext } = await crypto.subtle.encapsulateBits({ name }, pair.publicKey);
    const opened = await crypto.subtle.decapsulateBits({ name }, pair.privateKey, ciphertext);
    return ciphertext.byteLength === facts.ciphertext && Buffer.from(opened).equals(Buffer.from(sharedKey));
  }
  const signature = await crypto.subtle.sign({ name }, pair.privateKey, data);
  return signature.byteLength === facts.signature && (await crypto.subtle.verify({ name }, pair.publicKey, signature, data));
}

// ---------------------------------------------------------------------------
// TLS, on the loopback interface
// ---------------------------------------------------------------------------
const EVERY_GROUP = Object.keys(TLS_GROUPS).join(':');
const listen = (target) => new Promise((resolve, reject) => {
  target.once('error', reject);
  target.listen(0, '127.0.0.1', () => resolve(target.address().port));
});
const shut = (target) => {
  target.closeAllConnections?.();
  target.close();
};

// A relay in front of a server, which keeps what the server sends back.
async function relay(port) {
  const chunks = [];
  const sockets = new Set();
  const front = net.createServer((down) => {
    const up = net.connect(port, '127.0.0.1');
    for (const socket of [up, down]) {
      sockets.add(socket);
      socket.on('error', () => {});
      socket.on('close', () => {
        up.destroy();
        down.destroy();
      });
    }
    up.on('data', (chunk) => {
      chunks.push(chunk);
      down.write(chunk);
    });
    down.on('data', (chunk) => up.write(chunk));
  });
  return {
    port: await listen(front),
    sent: () => Buffer.concat(chunks),
    close() {
      for (const socket of sockets) socket.destroy();
      front.close();
    },
  };
}

// The group and the size of the key share in the ServerHello of a TLS 1.3
// handshake, read from the bytes the server sent. A record is type (1), version
// (2), length (2). A ServerHello is type 2 (1), length (3), version (2), random
// (32), session id (1 + n), cipher suite (2), compression (1), extensions (2 + n).
// The key share is extension 51: group (2), length (2), share. A
// HelloRetryRequest has the same shape with a fixed random and no share; it is
// passed over.
const RETRY = 'cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c';
function serverHello(bytes) {
  let found = null;
  for (let at = 0; at + 5 <= bytes.length; at += 5 + bytes.readUInt16BE(at + 3)) {
    const body = bytes.subarray(at + 5, at + 5 + bytes.readUInt16BE(at + 3));
    if (bytes[at] !== 22 || body[0] !== 2 || body.subarray(6, 38).toString('hex') === RETRY) continue;
    let position = 38;
    position += 1 + body[position];
    position += 3;
    const end = position + 2 + body.readUInt16BE(position);
    position += 2;
    while (position < end) {
      const type = body.readUInt16BE(position);
      const size = body.readUInt16BE(position + 2);
      if (type === 51) found = { id: body.readUInt16BE(position + 4), share: body.readUInt16BE(position + 6) };
      position += 4 + size;
    }
  }
  return found;
}
const used = (hello, group) => hello !== null && hello.id === TLS_GROUPS[group].id && hello.share === TLS_GROUPS[group].share;

// Waits for a TLS client to finish its handshake, or to fail.
const settle = (socket) => new Promise((resolve) => {
  const timer = setTimeout(() => finish(false), 5000);
  function finish(ok) {
    clearTimeout(timer);
    socket.destroy();
    resolve(ok);
  }
  socket.once('secureConnect', () => finish(true));
  socket.once('error', () => finish(false));
});
const connect = (port, options) => settle(tls.connect({ host: '127.0.0.1', port, servername: 'localhost', ca: serverCertificate, ...options }));
function ourServer(options) {
  const made = tls.createServer({ ...identity, ...options }, (socket) => socket.end());
  made.on('tlsClientError', () => {});
  return made;
}

// A server of a case: a client of ours that offers `offer` gets through, and the
// ServerHello names `group`. With `refuse`, a client that offers only that gets nothing.
async function serverUses(made, group, offer, refuse) {
  made.on('tlsClientError', () => {});
  const port = await listen(made);
  const front = await relay(port);
  const through = await connect(front.port, offer);
  const hello = serverHello(front.sent());
  front.close();
  const refused = refuse ? !(await connect(port, { ecdhCurve: refuse })) : true;
  shut(made);
  return through && used(hello, group) && refused;
}
// A client of a case: it gets through to a server of ours that accepts `accept`,
// and the ServerHello names `group`. With `refuse`, it does not get through to a
// server that accepts only that.
async function clientUses(run, group, accept, refuse) {
  const ours = ourServer(accept);
  const front = await relay(await listen(ours));
  const through = await settle(await run({ ...input, port: front.port }));
  const hello = serverHello(front.sent());
  front.close();
  shut(ours);
  let refused = true;
  if (refuse) {
    const other = ourServer({ ecdhCurve: refuse });
    refused = !(await settle(await run({ ...input, port: await listen(other) })));
    shut(other);
  }
  return through && used(hello, group) && refused;
}

// ---------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------
const fileOf = (item) => readFileSync(join(HERE, item.file), 'utf8');
function publicKeyFileIs(item) {
  const text = fileOf(item);
  const key = crypto.createPublicKey(text);
  if (key.asymmetricKeyType !== item.set || !spkiIs(fromPem(text), item.set)) return false;
  // The certificate beside it carries the same key.
  const beside = new crypto.X509Certificate(readFileSync(join(HERE, item.file.replace(/\.pub$/, '.crt')), 'utf8'));
  if (!beside.publicKey.equals(key)) return false;
  return SETS[item.set].family !== 'ML-KEM' || crypto.encapsulate(key).ciphertext.length === SETS[item.set].ciphertext;
}
function certificateFileIs(item) {
  const parsed = new crypto.X509Certificate(fileOf(item));
  const issuer = new crypto.X509Certificate(readFileSync(join(HERE, item.issuer), 'utf8'));
  const issuerSet = issuer.publicKey.asymmetricKeyType;
  const now = Date.now();
  return parsed.publicKey.asymmetricKeyType === item.set
    && spkiIs(parsed.publicKey.export({ type: 'spki', format: 'der' }), item.set)
    && parsed.verify(issuer.publicKey)
    && parsed.signatureAlgorithmOid === SETS[issuerSet].oid
    && Date.parse(parsed.validFrom) < now && now < Date.parse(parsed.validTo);
}

// ---------------------------------------------------------------------------
// What each kind of case must have done. `run` is the function the case exports.
// ---------------------------------------------------------------------------
const sha256 = (value) => crypto.createHash('sha256').update(value).digest('hex');
const CHECKS = {
  'kem-pair': async (run, item) => pairIs(await run(input), item.set),
  'dsa-pair': async (run, item) => pairIs(await run(input), item.set),
  'web-kem-pair': async (run, item) => webPairIs(await run(input), item.set),
  'web-dsa-pair': async (run, item) => webPairIs(await run(input), item.set),
  'tls-server': async (run, item) => serverUses(await run(input), item.set, { ecdhCurve: item.set }, 'X25519'),
  'tls-client': (run, item) => clientUses(run, item.set, { ecdhCurve: EVERY_GROUP }, 'X25519'),
  'file-public-key': (_run, item) => publicKeyFileIs(item),
  'file-certificate': (_run, item) => certificateFileIs(item),
  // The level is not in the code: it comes with our key, or with what the runtime offers.
  'kem-encapsulate': async (run) => {
    const out = await run(input);
    return out.ciphertext.length === SETS['ml-kem-768'].ciphertext && crypto.decapsulate(kem.privateKey, out.ciphertext).equals(out.sharedKey);
  },
  'dsa-sign': async (run) => {
    const out = await run(input);
    return out.length === SETS['ml-dsa-65'].signature && crypto.verify(null, data, dsa.publicKey, out);
  },
  'tls-server-default': async (run, item) => serverUses(await run(input), item.expect.tlsGroup, {}),
  'tls-client-default': (run, item) => clientUses(run, item.expect.tlsGroup, {}),
  // The cases that name a level and do not use it: each did its own job.
  n01: async (run) => (await run(input)) === sha256(data),
  n02: async (run) => (await run(input)).includes('no longer accepted'),
  n03: async (run) => pairIs(await run(input), 'ml-kem-1024'),
  n04: async (run) => pairIs(await run(input), 'ml-kem-1024'),
  n05: async (run) => (await run(input)).length === 3,
  n06: async (run) => (await run(input)).startsWith('Replace this call'),
  n07: async (run) => (await run(input)) === 'keys/ml-kem-512',
  n08: async (run) => (await run(input)) === 'ML-KEM-512',
  n09: async (run) => {
    const out = await run(input);
    return out.was === 'ml-kem-512' && out.digest === sha256(data);
  },
  n10: async (run) => {
    const out = await run(input);
    return out.note.includes('ml-kem-512') && pairIs(out.keys, 'ml-kem-1024');
  },
  n11: async (run) => (await run(input)).publicKey.asymmetricKeyType === 'x25519',
  n12: async (run) => (await run(input)) === 5,
  n13: async (run) => pairIs(await run(input), 'ml-kem-1024'),
  n14: async (run) => pairIs(await run(input), 'ml-dsa-87'),
  n15: async (run) => (await run(input)) === true,
  n16: async (run) => serverUses(await run(input), 'X25519', { ecdhCurve: 'X25519' }, 'X25519MLKEM768'),
  n17: async (run) => serverUses(await run(input), 'SecP384r1MLKEM1024', { ecdhCurve: 'SecP384r1MLKEM1024' }, 'X25519MLKEM768'),
  n18: async (run) => {
    const out = await run(input);
    return out.note.includes('ml-kem-512') && pairIs(out.keys, 'ml-kem-1024');
  },
  n19: async (run) => (await run(input)).publicKey.asymmetricKeyType === 'x25519',
  n20: async (run) => (await run(input)) === sha256('ml-kem-512,ml-kem-768,ml-kem-1024,ml-dsa-44,ml-dsa-65,ml-dsa-87'),
  n21: async (run) => webPairIs(await run(input), 'ml-kem-1024'),
};

// No case finds a variable left by whoever started the run.
for (const name of new Set(cases.flatMap((item) => Object.keys(item.env ?? {})))) delete process.env[name];

const counts = new Map();
const failures = [];
for (const item of cases) {
  const count = counts.get(item.group) ?? { ran: 0, passed: 0 };
  counts.set(item.group, count);
  count.ran += 1;
  // The environment the case asks for, and no more: a variable another case set is not left behind.
  for (const [name, value] of Object.entries(item.env ?? {})) process.env[name] = value;
  try {
    let run = null;
    if (!item.op.startsWith('file-')) {
      const loaded = await import(pathToFileURL(join(HERE, 'cases', item.file)));
      run = loaded.run ?? loaded.default?.run;
    }
    if ((await CHECKS[item.op](run, item)) !== true) throw new Error('ran, and did not do what the case says');
    count.passed += 1;
  } catch (error) {
    failures.push(`${item.file}: ${error.code ?? ''} ${error.message}`.replace(/\s+/g, ' '));
  }
  for (const name of Object.keys(item.env ?? {})) delete process.env[name];
}

console.log(`Node.js ${process.version}, OpenSSL ${process.versions.openssl}`);
for (const [group, count] of counts) console.log(`${group.padEnd(10)} ${count.passed} of ${count.ran} ran and did what the case says`);
for (const failure of failures) console.log(`FAILED ${failure}`);
const total = [...counts.values()].reduce((sum, count) => sum + count.ran, 0);
console.log(failures.length === 0 ? `all ${total} cases passed` : `${failures.length} of ${total} cases FAILED`);

// What this runtime does when one end of a handshake names no group. The level
// such a handshake gets is written in no file, so no reader of code can find it.
if (process.argv.includes('--tls-defaults')) {
  console.log('\nTLS with one end that names no group, by the one group the other end names:');
  for (const group of Object.keys(TLS_GROUPS)) {
    const plain = ourServer({});
    const offered = await connect(await listen(plain), { ecdhCurve: group });
    shut(plain);
    const strict = ourServer({ ecdhCurve: group });
    const accepted = await connect(await listen(strict), {});
    shut(strict);
    console.log(`${group.padEnd(19)} client names it, server names none: ${offered ? 'handshake' : 'no handshake'}.  server names it, client names none: ${accepted ? 'handshake' : 'no handshake'}`);
  }
}
process.exit(failures.length === 0 ? 0 : 1);
