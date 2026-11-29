const crypto = require('node:crypto');

// 26. A key pair for encryption, made through WebCrypto
function newBrowserKeys() {
  return crypto.subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['encrypt', 'decrypt'],
  );
}

module.exports = { newBrowserKeys };
