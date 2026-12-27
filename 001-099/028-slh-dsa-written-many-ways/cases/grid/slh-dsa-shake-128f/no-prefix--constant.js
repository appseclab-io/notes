const crypto = require('crypto');

// Make an SLH-DSA key pair. require('crypto'), without the node: prefix. The name in a constant of the file.
const SIGNATURE = 'slh-dsa-shake-128f';

function run() {
  return crypto.generateKeyPairSync(SIGNATURE);
}

module.exports = { run };
