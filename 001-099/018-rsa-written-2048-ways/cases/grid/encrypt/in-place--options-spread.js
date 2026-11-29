// Encrypt with RSA: OAEP and SHA-256. No name for the module: the require call used in place. The options spread from defaults.
const BASE = { oaepHash: 'sha256' };

function run({ publicKey, secret }) {
  return require('node:crypto').publicEncrypt({ ...BASE, key: publicKey }, secret);
}

module.exports = { run };
