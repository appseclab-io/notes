const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

function run(input) {
  const jwk = JSON.parse(fs.readFileSync(path.join(__dirname, 'f2.jwk.json'), 'utf8'));
  return crypto.createPublicKey({ key: jwk, format: 'jwk' });
}

module.exports = { run };
