const subtle = crypto.subtle;
const { RSA_KEY } = require('./settings.js');

// Make an RSA key pair of 3,072 bits through WebCrypto. subtle of the global kept in a constant. The object from another file of the project.
function run() {
  return subtle.generateKey(RSA_KEY, false, ['sign', 'verify']);
}

module.exports = { run };
