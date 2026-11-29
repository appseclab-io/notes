const { subtle } = globalThis.crypto;

// Encrypt with RSA through WebCrypto: RSA-OAEP. subtle taken by name from the global. The name in a variable set on another line.
function run({ encryptionKey, secret }) {
  let name;
  name = 'RSA-OAEP';
  return subtle.encrypt({ name: name }, encryptionKey, secret);
}

module.exports = { run };
