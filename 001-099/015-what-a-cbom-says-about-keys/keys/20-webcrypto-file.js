const crypto = require('node:crypto');
const fs = require('node:fs');

// 20. WebCrypto: a private key imported from a file when the function runs
async function agree(peerPublicKey) {
  const der = fs.readFileSync('/etc/app/ecdh.p8');
  const privateKey = await crypto.subtle.importKey('pkcs8', der, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  return crypto.subtle.deriveBits({ name: 'ECDH', public: peerPublicKey }, privateKey, 256);
}

module.exports = { agree };
