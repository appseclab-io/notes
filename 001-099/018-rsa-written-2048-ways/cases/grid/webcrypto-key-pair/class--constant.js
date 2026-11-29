// Make an RSA key pair of 3,072 bits through WebCrypto. Inside a method of a class. The name in a constant of the file.
const ALGORITHM_NAME = 'RSASSA-PKCS1-v1_5';

class KeyMaker {
  run() {
    return crypto.subtle.generateKey({ name: ALGORITHM_NAME, modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, false, ['sign', 'verify']);
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };
