const settings = require('./settings.js');

// Encrypt with RSA: OAEP and SHA-256. No name for the module: the require call used in place. The name from another file of the project.
function run({ publicKey, secret }) {
  return require('node:crypto').publicEncrypt({ key: publicKey, oaepHash: settings.oaepHash }, secret);
}

module.exports = { run };
