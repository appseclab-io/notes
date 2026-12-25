const crypto = require('node:crypto');

async function run() {
  const alice = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
  const bob = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
  const s1 = await crypto.subtle.deriveBits({ name: 'X25519', public: bob.publicKey }, alice.privateKey, 256);
  const s2 = await crypto.subtle.deriveBits({ name: 'X25519', public: alice.publicKey }, bob.privateKey, 256);
  return { derive: [Buffer.from(s1), Buffer.from(s2), crypto.KeyObject.from(alice.publicKey)] };
}

module.exports = { run };
