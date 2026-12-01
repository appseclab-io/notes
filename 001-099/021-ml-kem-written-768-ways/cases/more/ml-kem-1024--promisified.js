const crypto = require('node:crypto');
const { promisify } = require('node:util');

const generateKeyPair = promisify(crypto.generateKeyPair);

// Make an ML-KEM key pair. The asynchronous call, promisified.
function run() {
  return generateKeyPair('ml-kem-1024');
}

module.exports = { run };
