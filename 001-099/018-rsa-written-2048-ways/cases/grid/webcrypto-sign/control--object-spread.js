const crypto = require('node:crypto');

// Sign with RSA through WebCrypto: RSA-PSS. The control: crypto.subtle of require('node:crypto'). The object spread from a base.
const BASE = { name: 'RSA-PSS' };

function run({ signingKey, data }) {
  return crypto.subtle.sign({ ...BASE, saltLength: 32 }, signingKey, data);
}

module.exports = { run };
