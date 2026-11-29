// Encrypt with RSA through WebCrypto: RSA-OAEP. subtle taken inside the function. The name in a constant of the file.
const ALGORITHM_NAME = 'RSA-OAEP';

function run({ encryptionKey, secret }) {
  const { subtle } = crypto;
  return subtle.encrypt({ name: ALGORITHM_NAME }, encryptionKey, secret);
}

module.exports = { run };
