const crypto = require('node:crypto');

function run(input) {
  return input === 'secp521r1';
}

module.exports = { run };
