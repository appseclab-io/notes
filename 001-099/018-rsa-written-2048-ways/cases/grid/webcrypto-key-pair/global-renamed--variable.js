const webCrypto = globalThis.crypto;

// Make an RSA key pair of 3,072 bits through WebCrypto. The global under another name. The name in a variable set on another line.
function run() {
  let name;
  name = 'RSASSA-PKCS1-v1_5';
  return webCrypto.subtle.generateKey({ name: name, modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, false, ['sign', 'verify']);
}

module.exports = { run };
