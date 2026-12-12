const crypto = require('node:crypto');

function run(input) {
  return crypto.getCurves().includes('prime256v1');
}

module.exports = { run };
