const crypto = require('node:crypto');

// Make an RSA key pair of 3,072 bits through WebCrypto. The control: crypto.subtle of require('node:crypto'). The object in a parameter with a default value.
function run(_input, algorithm = { name: 'RSASSA-PKCS1-v1_5', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }) {
  return crypto.subtle.generateKey(algorithm, false, ['sign', 'verify']);
}

module.exports = { run };
