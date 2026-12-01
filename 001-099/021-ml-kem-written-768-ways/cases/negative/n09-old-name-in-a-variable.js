const crypto = require('node:crypto');

// Kept for the audit record. No key is made here.
const previous = 'ml-kem-512';

function run({ data }) {
  return { was: previous, digest: crypto.createHash('sha256').update(data).digest('hex') };
}

module.exports = { run };
