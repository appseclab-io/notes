const crypto = require('node:crypto');

// 07. A private key the caller passes in
function agree(privateKey, peerPublicKey) {
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.setPrivateKey(privateKey);
  return ecdh.computeSecret(peerPublicKey);
}

module.exports = { agree };
