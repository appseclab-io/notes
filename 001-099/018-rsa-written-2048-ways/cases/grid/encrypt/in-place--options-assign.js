// Encrypt with RSA: OAEP and SHA-256. No name for the module: the require call used in place. The options joined with Object.assign.
const BASE = { oaepHash: 'sha256' };

function run({ publicKey, secret }) {
  return require('node:crypto').publicEncrypt(Object.assign({ key: publicKey }, BASE), secret);
}

module.exports = { run };
