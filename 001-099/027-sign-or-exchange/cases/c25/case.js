const crypto = require('node:crypto');

async function run() {
  const alice = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const bob = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const s1 = crypto.diffieHellman({ privateKey: alice.privateKey, publicKey: bob.publicKey });
  const s2 = crypto.diffieHellman({ privateKey: bob.privateKey, publicKey: alice.publicKey });
  return { derive: [s1, s2, alice.publicKey] };
}

module.exports = { run };
