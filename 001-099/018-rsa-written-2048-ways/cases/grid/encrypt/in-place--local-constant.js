// Encrypt with RSA: OAEP and SHA-256. No name for the module: the require call used in place. The name in a constant inside the function.
function run({ publicKey, secret }) {
  const hash = 'sha256';
  return require('node:crypto').publicEncrypt({ key: publicKey, oaepHash: hash }, secret);
}

module.exports = { run };
