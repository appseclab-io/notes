const webCrypto = globalThis.crypto;
const { RSA_KEY } = require('./settings.js');

// Make an RSA key pair of 3,072 bits through WebCrypto. The global under another name. The object from another file of the project.
function run() {
  return webCrypto.subtle.generateKey(RSA_KEY, false, ['sign', 'verify']);
}

module.exports = { run };
