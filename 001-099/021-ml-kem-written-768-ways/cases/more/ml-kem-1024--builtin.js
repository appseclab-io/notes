const crypto = process.getBuiltinModule('node:crypto');

// Make an ML-KEM key pair. process.getBuiltinModule('node:crypto'). The control: the name written in the call.
function run() {
  return crypto.generateKeyPairSync('ml-kem-1024');
}

module.exports = { run };
