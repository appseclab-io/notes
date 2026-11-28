const crypto = require('node:crypto');
const fs = require('node:fs');

// Local key: read from disk. Peer key: one public key the app keeps on disk.
const privateKey = fs.readFileSync('/etc/app/ecdh.key');
const peerPublicKey = fs.readFileSync('/etc/app/peer.pub');

function agree() {
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.setPrivateKey(privateKey);
  return ecdh.computeSecret(peerPublicKey);
}

module.exports = { agree };
