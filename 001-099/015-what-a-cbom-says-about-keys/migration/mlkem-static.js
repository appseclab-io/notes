const crypto = require('node:crypto');

// ML-KEM-768 with a long-lived key pair on Bob's side. A KEM has no call that
// takes "my private key and your public key". The sender encapsulates to the
// public key, gets a new secret every time, and has to send the ciphertext.
const bob = crypto.generateKeyPairSync('ml-kem-768');

function session() {
  const { sharedKey, ciphertext } = crypto.encapsulate(bob.publicKey);
  return {
    messages: [ciphertext],
    aliceSecret: sharedKey,
    bobSecret: crypto.decapsulate(bob.privateKey, ciphertext),
  };
}

// Someone who is not Alice sends Bob a ciphertext. Bob's key opens it like any other.
function outsider() {
  const { sharedKey, ciphertext } = crypto.encapsulate(bob.publicKey);
  const opened = crypto.decapsulate(bob.privateKey, ciphertext);
  return opened.equals(sharedKey) ? 'shares a secret with Bob, who cannot tell the sender' : 'is refused';
}

module.exports = { session, outsider };
