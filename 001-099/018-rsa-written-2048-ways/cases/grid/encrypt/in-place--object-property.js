// Encrypt with RSA: OAEP and SHA-256. No name for the module: the require call used in place. The name in a property of an object of the file.
const settings = { oaepHash: 'sha256' };

function run({ publicKey, secret }) {
  return require('node:crypto').publicEncrypt({ key: publicKey, oaepHash: settings.oaepHash }, secret);
}

module.exports = { run };
