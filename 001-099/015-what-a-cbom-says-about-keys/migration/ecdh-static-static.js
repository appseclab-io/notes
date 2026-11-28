const crypto = require('node:crypto');

// Key agreement between two long-lived key pairs. Each side already holds the
// other's public key, so a session needs no message, and only the holders of the
// two private keys can compute the secret. The pairs are generated here so that
// the file runs alone; in an app they would be loaded.
const alice = crypto.createECDH('prime256v1');
alice.generateKeys();
const bob = crypto.createECDH('prime256v1');
bob.generateKeys();

function session() {
  return {
    messages: [],
    aliceSecret: alice.computeSecret(bob.getPublicKey()),
    bobSecret: bob.computeSecret(alice.getPublicKey()),
  };
}

// Someone with Alice's public key and no private key of hers tries to get the
// secret Alice and Bob share.
function outsider() {
  const mallory = crypto.createECDH('prime256v1');
  mallory.generateKeys();
  const guess = mallory.computeSecret(bob.getPublicKey());
  return guess.equals(session().bobSecret) ? 'gets the secret' : 'does not get the secret';
}

module.exports = { session, outsider };
