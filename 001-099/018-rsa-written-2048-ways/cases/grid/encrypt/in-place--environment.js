// Encrypt with RSA: OAEP and SHA-256. No name for the module: the require call used in place. The name from an environment variable, with a default.
function run({ publicKey, secret }) {
  return require('node:crypto').publicEncrypt({ key: publicKey, oaepHash: process.env.OAEP_HASH || 'sha256' }, secret);
}

module.exports = { run };
