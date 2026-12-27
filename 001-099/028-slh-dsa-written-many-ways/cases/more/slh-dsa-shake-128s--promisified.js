const crypto = require('node:crypto');
const { promisify } = require('node:util');

const generateKeyPair = promisify(crypto.generateKeyPair);

// Make an SLH-DSA key pair. The asynchronous call, promisified.
function run() {
  return generateKeyPair('slh-dsa-shake-128s');
}

module.exports = { run };
