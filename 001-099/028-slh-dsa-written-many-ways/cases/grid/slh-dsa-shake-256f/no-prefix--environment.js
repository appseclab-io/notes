const crypto = require('crypto');

// Make an SLH-DSA key pair. require('crypto'), without the node: prefix. The name from an environment variable the run does not set, with the same name as the default.
function run() {
  return crypto.generateKeyPairSync(process.env.SIGNATURE_ALGORITHM || 'slh-dsa-shake-256f');
}

module.exports = { run };
