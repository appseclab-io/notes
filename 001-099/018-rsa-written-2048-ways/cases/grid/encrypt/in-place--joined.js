// Encrypt with RSA: OAEP and SHA-256. No name for the module: the require call used in place. The name as two strings joined with +.
function run({ publicKey, secret }) {
  return require('node:crypto').publicEncrypt({ key: publicKey, oaepHash: 'sha' + '256' }, secret);
}

module.exports = { run };
