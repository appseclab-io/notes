// Encrypt with RSA: OAEP and SHA-256. require inside the function. The options joined with Object.assign.
const BASE = { oaepHash: 'sha256' };

function run({ publicKey, secret }) {
  const crypto = require('node:crypto');
  return crypto.publicEncrypt(Object.assign({ key: publicKey }, BASE), secret);
}

module.exports = { run };
