const crypto = require('node:crypto');
const fs = require('node:fs');

// 09. A private key returned by a function of the same file, which reads it from disk
function loadKey() {
  return fs.readFileSync('/etc/app/ecdh.key');
}

function agree(peerPublicKey) {
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.setPrivateKey(loadKey());
  return ecdh.computeSecret(peerPublicKey);
}

module.exports = { agree };
