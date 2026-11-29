// Encrypt with RSA through WebCrypto: RSA-OAEP. subtle taken inside the function. The name in a variable set on another line.
function run({ encryptionKey, secret }) {
  const { subtle } = crypto;
  let name;
  name = 'RSA-OAEP';
  return subtle.encrypt({ name: name }, encryptionKey, secret);
}

module.exports = { run };
