const crypto = require('node:crypto');

async function run() {
  const alice = crypto.createECDH('prime256v1');
  const bob = crypto.createECDH('prime256v1');
  const a = alice.generateKeys();
  const b = bob.generateKeys();
  return { derive: [alice.computeSecret(b), bob.computeSecret(a), alice] };
}

module.exports = { run };
