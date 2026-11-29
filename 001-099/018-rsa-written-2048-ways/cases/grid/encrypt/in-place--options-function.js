// Encrypt with RSA: OAEP and SHA-256. No name for the module: the require call used in place. The options returned by a function.
function sealOptions(key) {
  return { key, oaepHash: 'sha256' };
}

function run({ publicKey, secret }) {
  return require('node:crypto').publicEncrypt(sealOptions(publicKey), secret);
}

module.exports = { run };
