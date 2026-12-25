const crypto = require('node:crypto');

async function run() {
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, true, ['sign', 'verify']);
  const data = Buffer.from('release 1.0');
  const signature = Buffer.from(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, pair.privateKey, data));
  const publicKey = crypto.KeyObject.from(pair.publicKey);
  return { sign: [publicKey, data, signature, { hash: 'sha256', dsaEncoding: 'ieee-p1363' }] };
}

module.exports = { run };
