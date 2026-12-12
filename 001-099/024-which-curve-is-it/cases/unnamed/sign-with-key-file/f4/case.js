const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

function run(input) {
  const key = crypto.createPrivateKey(fs.readFileSync(path.join(__dirname, 'f4.key')));
  return crypto.sign(null, Buffer.from('message'), key);
}

module.exports = { run };
