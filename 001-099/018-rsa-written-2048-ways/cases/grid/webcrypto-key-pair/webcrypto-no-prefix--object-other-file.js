const { webcrypto } = require('crypto');
const { RSA_KEY } = require('./settings.js');

// Make an RSA key pair of 3,072 bits through WebCrypto. webcrypto taken by name from require('crypto'). The object from another file of the project.
function run() {
  return webcrypto.subtle.generateKey(RSA_KEY, false, ['sign', 'verify']);
}

module.exports = { run };
