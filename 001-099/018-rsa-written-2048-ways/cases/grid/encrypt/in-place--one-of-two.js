// Encrypt with RSA: OAEP and SHA-256. No name for the module: the require call used in place. One of two names, both RSA.
function run({ publicKey, secret }, other) {
  return require('node:crypto').publicEncrypt({ key: publicKey, oaepHash: other ? 'sha512' : 'sha256' }, secret);
}

module.exports = { run };
