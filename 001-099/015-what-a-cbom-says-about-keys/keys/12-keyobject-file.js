const crypto = require('node:crypto');
const fs = require('node:fs');

// 12. A key object made from a PEM file when the module loads
const privateKey = crypto.createPrivateKey(fs.readFileSync('/etc/app/ecdh.pem'));

function agree(peerPublicKey) {
  return crypto.diffieHellman({ privateKey, publicKey: peerPublicKey });
}

module.exports = { agree };
