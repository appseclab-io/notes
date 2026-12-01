// What Node.js reads from each of the 1,024 files: the key, or a refusal. Run inside the scanner's image, so it is
// the Node.js and the OpenSSL that cdxgen runs on. Verdicts as in readers.py; Node.js has no reader for a PKCS #7
// bundle or a PKCS #12 truststore.
// usage: node readers-node.mjs   (reads grid/manifest.json, prints JSON)
import { X509Certificate, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const grid = new URL('./grid/', import.meta.url).pathname;
const manifest = JSON.parse(readFileSync(join(grid, 'manifest.json'), 'utf8'));
const numbers = Object.fromEntries(manifest.keys.map((k) => [k.key, [BigInt(k.n), BigInt(k.e)]]));

function tlv(b, i) {
  let n = b[i + 1];
  let j = i + 2;
  if (n & 0x80) {
    const k = n & 0x7f;
    n = 0;
    for (let x = 0; x < k; x++) n = n * 256 + b[j + x];
    j += k;
  }
  return { body: b.subarray(j, j + n), next: j + n };
}
function signed(bytes) {
  let v = BigInt(`0x${Buffer.from(bytes).toString('hex') || '0'}`);
  if (bytes.length && bytes[0] & 0x80) v -= 1n << BigInt(8 * bytes.length);
  return v;
}
// Node.js writes the key back as DER; we read the two numbers out of it ourselves.
function keyNumbers(key) {
  const spki = tlv(key.export({ type: 'spki', format: 'der' }), 0).body;
  const algorithm = tlv(spki, 0);
  const rsa = tlv(tlv(spki, algorithm.next).body.subarray(1), 0).body;
  const n = tlv(rsa, 0);
  return [signed(n.body), signed(tlv(rsa, n.next).body)];
}

const result = {};
for (const item of manifest.files) {
  const c = item.container.slice(0, 2);
  if (c === 'c5' || c === 'c7') {
    result[item.path] = 'no reader';
    continue;
  }
  let data = readFileSync(join(grid, item.path));
  let key;
  let certRead = false;
  try {
    if (c === 'c1') {
      key = createPublicKey(data);
    } else {
      if (c === 'c8') data = Buffer.from(/tls\.crt: (\S+)/.exec(data.toString())[1], 'base64');
      const cert = new X509Certificate(data);
      certRead = true;
      key = cert.publicKey;
    }
    const [n, e] = keyNumbers(key);
    const [wn, we] = numbers[item.key];
    result[item.path] = n === wn && e === we ? 'same' : 'other';
  } catch {
    result[item.path] = certRead ? 'cert-only' : 'refused';
  }
}
console.log(JSON.stringify(result));
