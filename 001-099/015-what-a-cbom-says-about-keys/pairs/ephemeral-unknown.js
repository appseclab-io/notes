const crypto = require('node:crypto');

// Local key: new on every call. Peer key: whatever the caller passes in.
function agree(peerPublicKey) {
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.generateKeys();
  return ecdh.computeSecret(peerPublicKey);
}

module.exports = { agree };
