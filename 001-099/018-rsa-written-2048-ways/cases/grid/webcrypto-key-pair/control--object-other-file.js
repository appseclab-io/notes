const crypto = require('node:crypto');
const { RSA_KEY } = require('./settings.js');

// Make an RSA key pair of 3,072 bits through WebCrypto. The control: crypto.subtle of require('node:crypto'). The object from another file of the project.
function run() {
  return crypto.subtle.generateKey(RSA_KEY, false, ['sign', 'verify']);
}

module.exports = { run };
