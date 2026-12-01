const { subtle } = globalThis.crypto;

// Make an ML-KEM key pair through WebCrypto. subtle taken by name from the global. The control: the name written in the call.
function run() {
  return subtle.generateKey({ name: 'ML-KEM-1024' }, false, ['encapsulateBits', 'decapsulateBits']);
}

module.exports = { run };
