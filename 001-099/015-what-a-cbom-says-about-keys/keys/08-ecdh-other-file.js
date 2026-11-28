const crypto = require('node:crypto');
const { privateKey } = require('./keystore');

// 08. A private key that another file of the app reads from disk
function agree(peerPublicKey) {
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.setPrivateKey(privateKey);
  return ecdh.computeSecret(peerPublicKey);
}

module.exports = { agree };
