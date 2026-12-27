const crypto = require('node:crypto');

// Signs with whatever key arrives. The parameter set comes with the key.
function run({ data, slhPrivateKey }) {
  return crypto.sign(null, data, slhPrivateKey);
}

module.exports = { run };
