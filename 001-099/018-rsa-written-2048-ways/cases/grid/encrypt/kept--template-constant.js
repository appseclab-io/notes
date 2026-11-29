const crypto = require('node:crypto');

const encrypt = crypto.publicEncrypt;

// Encrypt with RSA: OAEP and SHA-256. The function kept in a variable. The name in a template literal with a constant inside.
function run({ publicKey, secret }) {
  const bits = 256;
  return encrypt({ key: publicKey, oaepHash: `sha${bits}` }, secret);
}

module.exports = { run };
