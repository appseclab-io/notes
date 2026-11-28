const crypto = require('node:crypto');

// Key agreement with a new key pair on each side for every session.
// Each side sends one message: its public key.
function session() {
  const alice = crypto.createECDH('prime256v1');
  const bob = crypto.createECDH('prime256v1');
  const messages = [alice.generateKeys(), bob.generateKeys()];
  return {
    messages,
    aliceSecret: alice.computeSecret(messages[1]),
    bobSecret: bob.computeSecret(messages[0]),
  };
}

// Someone who holds neither private key tries to open a session with Bob.
function outsider() {
  return 'no long-lived key on either side: there is nobody to pass for';
}

module.exports = { session, outsider };
