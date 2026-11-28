const crypto = require('node:crypto');

// 05. A private key taken from an environment variable
function agree(peerPublicKey) {
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.setPrivateKey(process.env.ECDH_PRIVATE_KEY, 'hex');
  return ecdh.computeSecret(peerPublicKey);
}

module.exports = { agree };
