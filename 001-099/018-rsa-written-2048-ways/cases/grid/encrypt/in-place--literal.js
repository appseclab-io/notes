// Encrypt with RSA: OAEP and SHA-256. No name for the module: the require call used in place. The control: written in the call.
function run({ publicKey, secret }) {
  return require('node:crypto').publicEncrypt({ key: publicKey, oaepHash: 'sha256' }, secret);
}

module.exports = { run };
