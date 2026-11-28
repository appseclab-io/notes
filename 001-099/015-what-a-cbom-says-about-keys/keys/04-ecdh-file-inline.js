const crypto = require('node:crypto');
const fs = require('node:fs');

// 04. A private key read from disk inside the call that sets it
function agree(peerPublicKey) {
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.setPrivateKey(fs.readFileSync('/etc/app/ecdh.key'));
  return ecdh.computeSecret(peerPublicKey);
}

module.exports = { agree };
