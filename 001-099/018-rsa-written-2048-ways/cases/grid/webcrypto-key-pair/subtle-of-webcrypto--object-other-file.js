const { subtle } = require('node:crypto').webcrypto;
const { RSA_KEY } = require('./settings.js');

// Make an RSA key pair of 3,072 bits through WebCrypto. subtle taken from webcrypto of the module. The object from another file of the project.
function run() {
  return subtle.generateKey(RSA_KEY, false, ['sign', 'verify']);
}

module.exports = { run };
