const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const publicKey = fs.readFileSync(path.join(__dirname, 'keys', 'shared-a.pub'));

function seal(secret) {
  return crypto.publicEncrypt(
    { key: publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
    secret,
  );
}

module.exports = { seal };
