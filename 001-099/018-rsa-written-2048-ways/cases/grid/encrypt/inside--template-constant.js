// Encrypt with RSA: OAEP and SHA-256. require inside the function. The name in a template literal with a constant inside.
function run({ publicKey, secret }) {
  const crypto = require('node:crypto');
  const bits = 256;
  return crypto.publicEncrypt({ key: publicKey, oaepHash: `sha${bits}` }, secret);
}

module.exports = { run };
