const crypto = require('node:crypto');

async function run() {
  const id = crypto.generateKeyPairSync('ed25519');
  const alice = crypto.generateKeyPairSync('x25519');
  const bob = crypto.generateKeyPairSync('x25519');
  const s1 = crypto.diffieHellman({ privateKey: alice.privateKey, publicKey: bob.publicKey });
  const s2 = crypto.diffieHellman({ privateKey: bob.privateKey, publicKey: alice.publicKey });
  const data = alice.publicKey.export({ type: 'spki', format: 'der' });
  return { sign: [id.publicKey, data, crypto.sign(null, data, id.privateKey), null], derive: [s1, s2, alice.publicKey] };
}

module.exports = { run };
