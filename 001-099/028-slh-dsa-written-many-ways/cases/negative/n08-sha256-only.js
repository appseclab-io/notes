const crypto = require('node:crypto');

const FUTURE = 'slh-dsa-sha2-192s';

function run({ data }) {
  return { planned: FUTURE, digest: crypto.createHash('sha256').update(data).digest('hex') };
}

module.exports = { run };
