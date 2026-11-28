const crypto = require('node:crypto');

// 02. One key pair made when the module loads, used by every call
const ecdh = crypto.createECDH('prime256v1');
ecdh.generateKeys();

function agree(peerPublicKey) {
  return ecdh.computeSecret(peerPublicKey);
}

module.exports = { agree };
