// Encrypt with RSA: OAEP and SHA-256. No name for the module: the require call used in place. The options under a name.
function run({ publicKey, secret }) {
  const options = { key: publicKey, oaepHash: 'sha256' };
  return require('node:crypto').publicEncrypt(options, secret);
}

module.exports = { run };
