const crypto = process.getBuiltinModule('node:crypto');

// Make an RSA key pair of 3,072 bits. process.getBuiltinModule('node:crypto'). The control: written in the call.
function run() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
}

module.exports = { run };
