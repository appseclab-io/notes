const crypto = require('node:crypto');
const fs = require('node:fs');

// Local key: new on every call. Peer key: one public key the app keeps on disk.
const peerPublicKey = fs.readFileSync('/etc/app/peer.pub');

function agree() {
  const ecdh = crypto.createECDH('prime256v1');
  const ourPublicKey = ecdh.generateKeys();
  return { ourPublicKey, secret: ecdh.computeSecret(peerPublicKey) };
}

module.exports = { agree };
