const webCrypto = globalThis.crypto;

// Make an RSA key pair of 3,072 bits through WebCrypto. The global under another name. The object in a property of an object of the file.
const settings = { keys: { name: 'RSASSA-PKCS1-v1_5', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' } };

function run() {
  return webCrypto.subtle.generateKey(settings.keys, false, ['sign', 'verify']);
}

module.exports = { run };
