const crypto = require('node:crypto');

async function run() {
  const alice = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const bob = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const s1 = crypto.diffieHellman({ privateKey: alice.privateKey, publicKey: bob.publicKey });
  const s2 = crypto.diffieHellman({ privateKey: bob.privateKey, publicKey: alice.publicKey });
  const data = Buffer.from('handshake');
  return { sign: [alice.publicKey, data, crypto.sign('sha256', data, alice.privateKey), 'sha256'], derive: [s1, s2, alice.publicKey] };
}

module.exports = { run };
