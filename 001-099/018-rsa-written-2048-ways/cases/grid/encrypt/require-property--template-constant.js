const publicEncrypt = require('node:crypto').publicEncrypt;

// Encrypt with RSA: OAEP and SHA-256. The function as a property of the require call. The name in a template literal with a constant inside.
function run({ publicKey, secret }) {
  const bits = 256;
  return publicEncrypt({ key: publicKey, oaepHash: `sha${bits}` }, secret);
}

module.exports = { run };
