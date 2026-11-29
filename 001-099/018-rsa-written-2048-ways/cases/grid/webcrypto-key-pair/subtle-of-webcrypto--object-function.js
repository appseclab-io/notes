const { subtle } = require('node:crypto').webcrypto;

// Make an RSA key pair of 3,072 bits through WebCrypto. subtle taken from webcrypto of the module. The object returned by a function.
function keyAlgorithm() {
  return { name: 'RSASSA-PKCS1-v1_5', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' };
}

function run() {
  return subtle.generateKey(keyAlgorithm(), false, ['sign', 'verify']);
}

module.exports = { run };
