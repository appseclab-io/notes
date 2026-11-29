const { webcrypto } = require('crypto');

// Make an RSA key pair of 3,072 bits through WebCrypto. webcrypto taken by name from require('crypto'). The name from an environment variable, with a default.
function run() {
  return webcrypto.subtle.generateKey({ name: process.env.KEY_ALGORITHM || 'RSASSA-PKCS1-v1_5', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, false, ['sign', 'verify']);
}

module.exports = { run };
