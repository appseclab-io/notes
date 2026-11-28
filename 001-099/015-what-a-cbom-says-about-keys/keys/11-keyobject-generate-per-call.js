const crypto = require('node:crypto');

// 11. A new key pair object inside the function, on every call
function agree(peerPublicKey) {
  const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  return crypto.diffieHellman({ privateKey, publicKey: peerPublicKey });
}

module.exports = { agree };
