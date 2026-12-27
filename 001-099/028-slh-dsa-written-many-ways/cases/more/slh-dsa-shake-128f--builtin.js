const crypto = process.getBuiltinModule('node:crypto');

// Make an SLH-DSA key pair. process.getBuiltinModule('node:crypto'). The control: the name written in the call.
function run() {
  return crypto.generateKeyPairSync('slh-dsa-shake-128f');
}

module.exports = { run };
