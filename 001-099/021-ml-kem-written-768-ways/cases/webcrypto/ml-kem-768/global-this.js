// Make an ML-KEM key pair through WebCrypto. globalThis.crypto. The control: the name written in the call.
function run() {
  return globalThis.crypto.subtle.generateKey({ name: 'ML-KEM-768' }, false, ['encapsulateBits', 'decapsulateBits']);
}

module.exports = { run };
