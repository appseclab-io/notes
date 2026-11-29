const crypto = require('node:crypto');
const { promisify } = require('node:util');

const generateKeyPair = promisify(crypto.generateKeyPair);

// Make an RSA key pair of 3,072 bits. The asynchronous call, promisified.
function run() {
  return generateKeyPair('rsa', { modulusLength: 3072 });
}

module.exports = { run };
