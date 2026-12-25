const crypto = require('node:crypto');

async function run() {
  const alice = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-384' }, true, ['deriveBits']);
  const bob = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-384' }, true, ['deriveBits']);
  const s1 = await crypto.subtle.deriveBits({ name: 'ECDH', public: bob.publicKey }, alice.privateKey, 384);
  const s2 = await crypto.subtle.deriveBits({ name: 'ECDH', public: alice.publicKey }, bob.privateKey, 384);
  return { derive: [Buffer.from(s1), Buffer.from(s2), crypto.KeyObject.from(alice.publicKey)] };
}

module.exports = { run };
