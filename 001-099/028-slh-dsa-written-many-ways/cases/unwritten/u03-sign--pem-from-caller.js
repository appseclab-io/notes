const crypto = require('node:crypto');

// Reads a key from PEM text and signs with it.
function run({ data, slhPrivatePem }) {
  const key = crypto.createPrivateKey(slhPrivatePem);
  return crypto.sign(null, data, key);
}

module.exports = { run };
