const crypto = require('node:crypto');

async function run() {
  const docs = 'crypto.createECDH(\'prime256v1\') and crypto.sign(null, data, ed25519Key)';
  return docs.length;
}

module.exports = { run };
