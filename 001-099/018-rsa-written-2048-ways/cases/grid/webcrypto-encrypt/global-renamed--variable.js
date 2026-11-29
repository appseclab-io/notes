const webCrypto = globalThis.crypto;

// Encrypt with RSA through WebCrypto: RSA-OAEP. The global under another name. The name in a variable set on another line.
function run({ encryptionKey, secret }) {
  let name;
  name = 'RSA-OAEP';
  return webCrypto.subtle.encrypt({ name: name }, encryptionKey, secret);
}

module.exports = { run };
