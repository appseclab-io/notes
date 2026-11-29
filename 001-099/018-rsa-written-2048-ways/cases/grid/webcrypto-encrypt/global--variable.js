// Encrypt with RSA through WebCrypto: RSA-OAEP. The global crypto, with no import. The name in a variable set on another line.
function run({ encryptionKey, secret }) {
  let name;
  name = 'RSA-OAEP';
  return crypto.subtle.encrypt({ name: name }, encryptionKey, secret);
}

module.exports = { run };
