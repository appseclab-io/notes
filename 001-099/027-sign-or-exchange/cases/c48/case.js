const crypto = require('node:crypto');

async function run() {
  return { kex: 'curve25519-sha256', hostKey: 'ssh-ed25519' };
}

module.exports = { run };
