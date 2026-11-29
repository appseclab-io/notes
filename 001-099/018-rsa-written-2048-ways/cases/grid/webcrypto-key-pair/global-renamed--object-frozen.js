const webCrypto = globalThis.crypto;

// Make an RSA key pair of 3,072 bits through WebCrypto. The global under another name. The object frozen, in a constant of the file.
const RSA_KEY = Object.freeze({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' });

function run() {
  return webCrypto.subtle.generateKey(RSA_KEY, false, ['sign', 'verify']);
}

module.exports = { run };
