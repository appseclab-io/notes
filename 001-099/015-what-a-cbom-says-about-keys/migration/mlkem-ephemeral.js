const crypto = require('node:crypto');

// The same exchange with ML-KEM-768 (FIPS 203): a new key pair for every session.
// Alice sends her public key, Bob answers with a ciphertext.
function session() {
  const alice = crypto.generateKeyPairSync('ml-kem-768');
  const publicKey = alice.publicKey.export({ type: 'spki', format: 'der' });
  const received = crypto.createPublicKey({ key: publicKey, type: 'spki', format: 'der' });
  const { sharedKey, ciphertext } = crypto.encapsulate(received);
  return {
    messages: [publicKey, ciphertext],
    aliceSecret: crypto.decapsulate(alice.privateKey, ciphertext),
    bobSecret: sharedKey,
  };
}

function outsider() {
  return 'no long-lived key on either side: there is nobody to pass for';
}

module.exports = { session, outsider };
