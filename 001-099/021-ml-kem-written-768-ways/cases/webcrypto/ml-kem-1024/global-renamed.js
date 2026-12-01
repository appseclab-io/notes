const webCrypto = globalThis.crypto;

// Make an ML-KEM key pair through WebCrypto. The global under another name. The control: the name written in the call.
function run() {
  return webCrypto.subtle.generateKey({ name: 'ML-KEM-1024' }, false, ['encapsulateBits', 'decapsulateBits']);
}

module.exports = { run };
