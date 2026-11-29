const publicEncrypt = require('node:crypto').publicEncrypt;

// Encrypt with RSA: OAEP and SHA-256. The function as a property of the require call. The options joined with Object.assign.
const BASE = { oaepHash: 'sha256' };

function run({ publicKey, secret }) {
  return publicEncrypt(Object.assign({ key: publicKey }, BASE), secret);
}

module.exports = { run };
