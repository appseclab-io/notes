const crypto = require('node:crypto');

// A fingerprint of the names the settings page offers. It makes no key.
const NAMES = ['ml-kem-512', 'ml-kem-768', 'ml-kem-1024', 'ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87'];

function run() {
  return crypto.createHash('sha256').update(NAMES.join(',')).digest('hex');
}

module.exports = { run };
