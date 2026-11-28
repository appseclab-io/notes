const crypto = require('node:crypto');

// 13. Key objects the caller passes in
function agree(privateKey, peerPublicKey) {
  return crypto.diffieHellman({ privateKey, publicKey: peerPublicKey });
}

module.exports = { agree };
