// Make an RSA key pair of 3,072 bits through WebCrypto. The global crypto, with no import. The object spread from a base.
const BASE = { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' };

function run() {
  return crypto.subtle.generateKey({ ...BASE, modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]) }, false, ['sign', 'verify']);
}

module.exports = { run };
