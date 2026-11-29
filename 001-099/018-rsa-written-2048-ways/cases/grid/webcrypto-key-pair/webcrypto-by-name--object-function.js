const { webcrypto } = require('node:crypto');

// Make an RSA key pair of 3,072 bits through WebCrypto. webcrypto taken by name from the module. The object returned by a function.
function keyAlgorithm() {
  return { name: 'RSASSA-PKCS1-v1_5', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' };
}

function run() {
  return webcrypto.subtle.generateKey(keyAlgorithm(), false, ['sign', 'verify']);
}

module.exports = { run };
