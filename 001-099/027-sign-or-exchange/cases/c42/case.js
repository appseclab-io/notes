const crypto = require('node:crypto');

async function run() {
  const id = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const alice = crypto.generateKeyPairSync('x25519');
  const bob = crypto.generateKeyPairSync('x25519');
  const s1 = crypto.diffieHellman({ privateKey: alice.privateKey, publicKey: bob.publicKey });
  const s2 = crypto.diffieHellman({ privateKey: bob.privateKey, publicKey: alice.publicKey });
  const data = Buffer.from('handshake');
  return { sign: [id.publicKey, data, crypto.sign('sha256', data, id.privateKey), 'sha256'], derive: [s1, s2, alice.publicKey] };
}

module.exports = { run };
