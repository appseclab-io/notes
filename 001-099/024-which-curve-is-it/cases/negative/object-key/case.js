const crypto = require('node:crypto');

function run(input) {
  const docs = { 'P-256': 'NIST curve', Ed448: 'Edwards curve' };
  return Object.keys(docs);
}

module.exports = { run };
