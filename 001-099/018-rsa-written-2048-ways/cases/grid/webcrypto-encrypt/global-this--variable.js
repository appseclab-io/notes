// Encrypt with RSA through WebCrypto: RSA-OAEP. globalThis.crypto. The name in a variable set on another line.
function run({ encryptionKey, secret }) {
  let name;
  name = 'RSA-OAEP';
  return globalThis.crypto.subtle.encrypt({ name: name }, encryptionKey, secret);
}

module.exports = { run };
