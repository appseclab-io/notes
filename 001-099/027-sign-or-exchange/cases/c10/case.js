const crypto = require('node:crypto');

async function run() {
  const pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const data = Buffer.from('release 1.0');
  const signature = Buffer.from(await crypto.subtle.sign({ name: 'Ed25519' }, pair.privateKey, data));
  const publicKey = crypto.KeyObject.from(pair.publicKey);
  return { sign: [publicKey, data, signature, null] };
}

module.exports = { run };
