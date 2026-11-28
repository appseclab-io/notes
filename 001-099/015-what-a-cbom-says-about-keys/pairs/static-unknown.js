const crypto = require('node:crypto');
const fs = require('node:fs');

// Local key: read from disk. Peer key: whatever the caller passes in.
const privateKey = fs.readFileSync('/etc/app/ecdh.key');

function agree(peerPublicKey) {
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.setPrivateKey(privateKey);
  return ecdh.computeSecret(peerPublicKey);
}

module.exports = { agree };
