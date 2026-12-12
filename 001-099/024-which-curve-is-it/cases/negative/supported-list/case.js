const crypto = require('node:crypto');

function run(input) {
  const SUPPORTED = ['prime256v1', 'secp384r1', 'secp521r1', 'ed25519'];
  return SUPPORTED.length;
}

module.exports = { run };
