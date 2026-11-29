const crypto = require('crypto');

// Encrypt with RSA: OAEP and SHA-256. require('crypto'), without the node: prefix. The options joined with Object.assign.
const BASE = { oaepHash: 'sha256' };

function run({ publicKey, secret }) {
  return crypto.publicEncrypt(Object.assign({ key: publicKey }, BASE), secret);
}

module.exports = { run };
