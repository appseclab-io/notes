// Encrypt with RSA: OAEP and SHA-256. No name for the module: the require call used in place. The name in a constant of the file.
const OAEP_HASH = 'sha256';

function run({ publicKey, secret }) {
  return require('node:crypto').publicEncrypt({ key: publicKey, oaepHash: OAEP_HASH }, secret);
}

module.exports = { run };
