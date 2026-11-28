const crypto = require('node:crypto');

// 19. WebCrypto: a new key pair inside the function, on every call
async function agree(peerPublicKey) {
  const local = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  return crypto.subtle.deriveBits({ name: 'ECDH', public: peerPublicKey }, local.privateKey, 256);
}

module.exports = { agree };
