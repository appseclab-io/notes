// Make an ML-KEM key pair through WebCrypto. subtle taken inside the function. The control: the name written in the call.
function run() {
  const { subtle } = crypto;
  return subtle.generateKey({ name: 'ML-KEM-1024' }, false, ['encapsulateBits', 'decapsulateBits']);
}

module.exports = { run };
