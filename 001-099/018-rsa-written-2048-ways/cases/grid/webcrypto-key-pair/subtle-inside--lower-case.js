// Make an RSA key pair of 3,072 bits through WebCrypto. subtle taken inside the function. The name in lower case.
function run() {
  const { subtle } = crypto;
  return subtle.generateKey({ name: 'rsassa-pkcs1-v1_5', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, false, ['sign', 'verify']);
}

module.exports = { run };
