// Encrypt with RSA through WebCrypto: RSA-OAEP. subtle taken inside the function. The object frozen, in a constant of the file.
const RSA_OAEP = Object.freeze({ name: 'RSA-OAEP' });

function run({ encryptionKey, secret }) {
  const { subtle } = crypto;
  return subtle.encrypt(RSA_OAEP, encryptionKey, secret);
}

module.exports = { run };
