const crypto = require('node:crypto');

// Kept for the audit record. Nothing here signs.
const previous = 'RSA-SHA256';

function run({ data }) {
  return { was: previous, digest: crypto.createHash('sha256').update(data).digest('hex') };
}

module.exports = { run };
