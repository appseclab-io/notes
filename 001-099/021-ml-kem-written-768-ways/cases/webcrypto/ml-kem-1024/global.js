// Make an ML-KEM key pair through WebCrypto. The global crypto, with no import. The control: the name written in the call.
function run() {
  return crypto.subtle.generateKey({ name: 'ML-KEM-1024' }, false, ['encapsulateBits', 'decapsulateBits']);
}

module.exports = { run };
