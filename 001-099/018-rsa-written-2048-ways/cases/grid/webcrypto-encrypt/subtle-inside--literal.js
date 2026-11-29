// Encrypt with RSA through WebCrypto: RSA-OAEP. subtle taken inside the function. The control: written in the call.
function run({ encryptionKey, secret }) {
  const { subtle } = crypto;
  return subtle.encrypt({ name: 'RSA-OAEP' }, encryptionKey, secret);
}

module.exports = { run };
