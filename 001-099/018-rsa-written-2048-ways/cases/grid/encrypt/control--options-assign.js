const crypto = require('node:crypto');

// Encrypt with RSA: OAEP and SHA-256. The control: const crypto = require('node:crypto'). The options joined with Object.assign.
const BASE = { oaepHash: 'sha256' };

function run({ publicKey, secret }) {
  return crypto.publicEncrypt(Object.assign({ key: publicKey }, BASE), secret);
}

module.exports = { run };
