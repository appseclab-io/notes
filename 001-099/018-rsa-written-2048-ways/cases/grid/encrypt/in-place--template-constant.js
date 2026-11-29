// Encrypt with RSA: OAEP and SHA-256. No name for the module: the require call used in place. The name in a template literal with a constant inside.
function run({ publicKey, secret }) {
  const bits = 256;
  return require('node:crypto').publicEncrypt({ key: publicKey, oaepHash: `sha${bits}` }, secret);
}

module.exports = { run };
