const crypto = require('node:crypto');

// 06. A private key written in the source. The value is made up for this file
function agree(peerPublicKey) {
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.setPrivateKey('0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20', 'hex');
  return ecdh.computeSecret(peerPublicKey);
}

module.exports = { agree };
