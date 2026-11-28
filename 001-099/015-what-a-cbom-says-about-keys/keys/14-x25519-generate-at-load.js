const crypto = require('node:crypto');

// 14. One X25519 key pair made when the module loads, used by every call
const local = crypto.generateKeyPairSync('x25519');

function agree(peerPublicKey) {
  return crypto.diffieHellman({ privateKey: local.privateKey, publicKey: peerPublicKey });
}

module.exports = { agree };
