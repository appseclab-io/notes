const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

function run(input) {
  const cert = new crypto.X509Certificate(fs.readFileSync(path.join(__dirname, 'f1.crt')));
  return cert.publicKey;
}

module.exports = { run };
