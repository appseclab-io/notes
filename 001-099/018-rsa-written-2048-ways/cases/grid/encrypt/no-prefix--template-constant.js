const crypto = require('crypto');

// Encrypt with RSA: OAEP and SHA-256. require('crypto'), without the node: prefix. The name in a template literal with a constant inside.
function run({ publicKey, secret }) {
  const bits = 256;
  return crypto.publicEncrypt({ key: publicKey, oaepHash: `sha${bits}` }, secret);
}

module.exports = { run };
