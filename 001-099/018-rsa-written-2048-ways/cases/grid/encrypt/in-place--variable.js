// Encrypt with RSA: OAEP and SHA-256. No name for the module: the require call used in place. The name in a variable set on another line.
function run({ publicKey, secret }) {
  let hash;
  hash = 'sha256';
  return require('node:crypto').publicEncrypt({ key: publicKey, oaepHash: hash }, secret);
}

module.exports = { run };
