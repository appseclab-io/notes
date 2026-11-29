// Make an RSA key pair of 3,072 bits through WebCrypto. subtle taken inside the function. The name in a constant of the file.
const ALGORITHM_NAME = 'RSASSA-PKCS1-v1_5';

function run() {
  const { subtle } = crypto;
  return subtle.generateKey({ name: ALGORITHM_NAME, modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, false, ['sign', 'verify']);
}

module.exports = { run };
