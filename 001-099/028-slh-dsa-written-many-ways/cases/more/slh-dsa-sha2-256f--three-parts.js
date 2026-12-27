const crypto = require('node:crypto');

// Make an SLH-DSA key pair. The name built from its parts.
const HASH = 'sha2';
const LEVEL = 256;
const PROFILE = 'f';

function run() {
  return crypto.generateKeyPairSync(`slh-dsa-${HASH}-${LEVEL}${PROFILE}`);
}

module.exports = { run };
