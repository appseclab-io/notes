const crypto = require('./lib/crypto.js');

// Encrypt with RSA: OAEP and SHA-256. The module re-exported by a file of the project. The name in a template literal with a constant inside.
function run({ publicKey, secret }) {
  const bits = 256;
  return crypto.publicEncrypt({ key: publicKey, oaepHash: `sha${bits}` }, secret);
}

module.exports = { run };
