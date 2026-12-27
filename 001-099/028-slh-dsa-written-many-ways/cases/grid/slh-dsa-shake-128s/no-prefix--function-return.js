const crypto = require('crypto');

// Make an SLH-DSA key pair. require('crypto'), without the node: prefix. The name returned by a function of the file.
function signatureName() {
  return 'slh-dsa-shake-128s';
}

function run() {
  return crypto.generateKeyPairSync(signatureName());
}

module.exports = { run };
