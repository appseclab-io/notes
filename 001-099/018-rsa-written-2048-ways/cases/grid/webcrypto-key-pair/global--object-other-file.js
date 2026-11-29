const { RSA_KEY } = require('./settings.js');

// Make an RSA key pair of 3,072 bits through WebCrypto. The global crypto, with no import. The object from another file of the project.
function run() {
  return crypto.subtle.generateKey(RSA_KEY, false, ['sign', 'verify']);
}

module.exports = { run };
