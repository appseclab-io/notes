// TLS 1.3 on the loopback interface, no other host: does a key share repeat
// across connections, and does a server accept one that does?
//
// RFC 9846 (TLS 1.3, July 2026), section 4.3.8: clients and servers MUST NOT
// reuse a key share for multiple connections, and, because RFC 8446 allowed
// it, receivers MUST permit reuse by the peer. So reuse never fails a
// handshake; only comparing the shares of several connections shows it.
//
// 1. A Node.js TLS server with a self-signed Ed25519 certificate (written in
//    DER below, since the image has no openssl command), and a relay that
//    copies the bytes both ways and keeps the first record of each side.
// 2. Eight handshakes by the Node.js client through the relay: the key
//    shares of every ClientHello and ServerHello, compared. A hybrid share
//    is two shares in one (X25519MLKEM768: the ML-KEM part, then 32 bytes of
//    X25519), so its parts are compared one by one: a server's ML-KEM part
//    is a new ciphertext every time, and would hide a repeated X25519 part.
// 3. The ClientHello of the first handshake sent again, straight to the
//    server, twice, with a new random each time and the same key share: a
//    client that reuses its share. What the server answers.
//
// Run it from the lab folder, inside the image, with the network off:
//   node tls/replay.mjs
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import net from 'node:net';
import tls from 'node:tls';

const HANDSHAKES = 8;
const REPLAYS = 2;

// A self-signed certificate for localhost, Ed25519, in DER.
const der = {
  length(n) {
    if (n < 0x80) {
      return Buffer.from([n]);
    }
    const bytes = [];
    for (let rest = n; rest > 0; rest >>= 8) {
      bytes.unshift(rest & 0xff);
    }
    return Buffer.from([0x80 | bytes.length, ...bytes]);
  },
  tlv: (tag, body) => Buffer.concat([Buffer.from([tag]), der.length(body.length), body]),
  seq: (...items) => der.tlv(0x30, Buffer.concat(items)),
  set: (...items) => der.tlv(0x31, Buffer.concat(items)),
};
const ed25519 = der.seq(der.tlv(0x06, Buffer.from([0x2b, 0x65, 0x70])));
const name = der.seq(der.set(der.seq(der.tlv(0x06, Buffer.from([0x55, 0x04, 0x03])), der.tlv(0x0c, Buffer.from('localhost')))));
const signing = generateKeyPairSync('ed25519');
const tbs = der.seq(
  der.tlv(0xa0, der.tlv(0x02, Buffer.from([2]))),
  der.tlv(0x02, Buffer.from([1])),
  ed25519,
  name,
  der.seq(der.tlv(0x17, Buffer.from('260101000000Z')), der.tlv(0x17, Buffer.from('360101000000Z'))),
  name,
  signing.publicKey.export({ type: 'spki', format: 'der' }),
);
const certificate = der.seq(tbs, ed25519, der.tlv(0x03, Buffer.concat([Buffer.from([0]), sign(null, tbs, signing.privateKey)])));
const pem = (label, body) => `-----BEGIN ${label}-----\n${body.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END ${label}-----\n`;

const GROUPS = new Map([
  [0x001d, 'X25519'],
  [0x0017, 'secp256r1'],
  [0x0018, 'secp384r1'],
  [0x11ec, 'X25519MLKEM768'],
  [0x11eb, 'SecP256r1MLKEM768'],
  [0x0201, 'MLKEM768'],
]);
const groupName = (id) => GROUPS.get(id) || `0x${id.toString(16).padStart(4, '0')}`;
// The parts of a share, by name. X25519MLKEM768 puts the ML-KEM part first
// and the X25519 part in the last 32 bytes, from the client and the server.
const partsOf = (share) =>
  share.group === 0x11ec
    ? [
        ['ML-KEM part', share.key.subarray(0, share.key.length - 32)],
        ['X25519 part', share.key.subarray(share.key.length - 32)],
      ]
    : [['whole share', share.key]];
const HRR_RANDOM = createHash('sha256').update('HelloRetryRequest').digest();
const fingerprint = (bytes) => createHash('sha256').update(bytes).digest('hex');

// The key shares of a ClientHello or ServerHello record.
function readHello(record) {
  const hs = record.subarray(5);
  const type = hs[0];
  const random = hs.subarray(6, 38);
  let p = 38;
  p += 1 + hs[p];
  if (type === 1) {
    p += 2 + hs.readUInt16BE(p);
    p += 1 + hs[p];
  } else {
    p += 3;
  }
  const end = p + 2 + hs.readUInt16BE(p);
  p += 2;
  const shares = [];
  const hrr = type === 2 && random.equals(HRR_RANDOM);
  while (p < end) {
    const extType = hs.readUInt16BE(p);
    const body = hs.subarray(p + 4, p + 4 + hs.readUInt16BE(p + 2));
    p += 4 + body.length;
    if (extType !== 0x0033 || hrr) {
      continue;
    }
    if (type === 1) {
      for (let q = 2; q < body.length; ) {
        const len = body.readUInt16BE(q + 2);
        shares.push({ group: body.readUInt16BE(q), key: body.subarray(q + 4, q + 4 + len) });
        q += 4 + len;
      }
    } else {
      shares.push({ group: body.readUInt16BE(0), key: body.subarray(4, 4 + body.readUInt16BE(2)) });
    }
  }
  return { type, hrr, randomAt: 5 + 6, shares };
}

// Collects bytes until the first TLS record is whole.
function firstRecord() {
  let buffer = Buffer.alloc(0);
  let record;
  return {
    push(chunk) {
      if (record) {
        return;
      }
      buffer = Buffer.concat([buffer, chunk]);
      if (buffer.length >= 5 && buffer.length >= 5 + buffer.readUInt16BE(3)) {
        record = buffer.subarray(0, 5 + buffer.readUInt16BE(3));
      }
    },
    get record() {
      return record;
    },
  };
}

const server = tls.createServer(
  { key: signing.privateKey.export({ type: 'pkcs8', format: 'pem' }), cert: pem('CERTIFICATE', certificate), minVersion: 'TLSv1.3' },
  (socket) => socket.end(),
);
server.on('tlsClientError', () => {});
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const serverPort = server.address().port;

const captured = [];
const relay = net.createServer((client) => {
  const upstream = net.connect(serverPort, '127.0.0.1');
  const fromClient = firstRecord();
  const fromServer = firstRecord();
  captured.push({ fromClient, fromServer });
  client.on('data', (chunk) => {
    fromClient.push(chunk);
    upstream.write(chunk);
  });
  upstream.on('data', (chunk) => {
    fromServer.push(chunk);
    client.write(chunk);
  });
  client.on('close', () => upstream.destroy());
  upstream.on('close', () => client.destroy());
  client.on('error', () => {});
  upstream.on('error', () => {});
});
await new Promise((resolve) => relay.listen(0, '127.0.0.1', resolve));

for (let index = 0; index < HANDSHAKES; index++) {
  await new Promise((resolve, reject) => {
    const socket = tls.connect({ host: '127.0.0.1', port: relay.address().port, servername: 'localhost', rejectUnauthorized: false, minVersion: 'TLSv1.3' }, () => {
      socket.end();
      resolve();
    });
    socket.on('error', reject);
  });
}
await new Promise((resolve) => setTimeout(resolve, 100));

console.log(`TLS 1.3 on 127.0.0.1, Node.js ${process.version}, OpenSSL ${process.versions.openssl}`);
// seen[side][group][part] is the list of fingerprints of that part.
const seen = { client: new Map(), server: new Map() };
const keep = (side, share) => {
  const group = seen[side].get(share.group) || new Map();
  for (const [part, bytes] of partsOf(share)) {
    group.set(part, [...(group.get(part) || []), fingerprint(bytes)]);
  }
  seen[side].set(share.group, group);
};
for (const { fromClient, fromServer } of captured) {
  for (const share of readHello(fromClient.record).shares) {
    keep('client', share);
  }
  for (const share of readHello(fromServer.record).shares) {
    keep('server', share);
  }
}
console.log(`${captured.length} handshakes by the Node.js client, through a relay that keeps the first record of each side`);
for (const side of ['client', 'server']) {
  for (const [group, parts] of seen[side]) {
    const sent = [...parts.values()][0].length;
    const text = [...parts].map(([part, list]) => `${part} ${new Set(list).size} distinct`).join(', ');
    console.log(`  ${side} key share ${groupName(group)} (${sent} ${side === 'client' ? 'offered' : 'sent'}): ${text}`);
  }
}

// The first ClientHello again, straight to the server, with a new random.
const original = captured[0].fromClient.record;
const reusedShares = readHello(original).shares.map((s) => groupName(s.group));
console.log(`the ClientHello of handshake 1 sent again ${REPLAYS} times, a new random each time, the same key shares (${reusedShares.join(', ')}):`);
for (let replay = 1; replay <= REPLAYS; replay++) {
  const hello = Buffer.from(original);
  randomBytes(32).copy(hello, readHello(hello).randomAt);
  const answer = await new Promise((resolve) => {
    const socket = net.connect(serverPort, '127.0.0.1', () => socket.write(hello));
    const reply = firstRecord();
    socket.on('data', (chunk) => {
      reply.push(chunk);
      if (reply.record) {
        socket.destroy();
        resolve(reply.record);
      }
    });
    socket.on('error', () => resolve(undefined));
  });
  if (!answer) {
    console.log(`  replay ${replay}: no answer`);
  } else if (answer[0] === 0x15) {
    console.log(`  replay ${replay}: alert, level ${answer[5]}, description ${answer[6]}`);
  } else if (answer[0] === 0x16 && answer[5] === 2) {
    const hello2 = readHello(answer);
    const share = hello2.shares[0];
    let text = '';
    if (share) {
      const before = seen.server.get(share.group) || new Map();
      text = `, server key share ${groupName(share.group)}: ${partsOf(share)
        .map(([part, bytes]) => `${part} ${(before.get(part) || []).includes(fingerprint(bytes)) ? 'seen before' : 'not seen before'}`)
        .join(', ')}`;
      keep('server', share);
    }
    console.log(`  replay ${replay}: ${hello2.hrr ? 'HelloRetryRequest' : 'ServerHello'}${text}`);
  } else {
    console.log(`  replay ${replay}: record type ${answer[0]}`);
  }
}
console.log('the replays stop after the ServerHello: the relay does not hold the private key of the client share');
relay.close();
server.close();
