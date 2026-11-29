// Sign with RSA through WebCrypto: RSA-PSS. subtle taken inside the function. The object in a property of an object of the file.
const settings = { signing: { name: 'RSA-PSS', saltLength: 32 } };

function run({ signingKey, data }) {
  const { subtle } = crypto;
  return subtle.sign(settings.signing, signingKey, data);
}

module.exports = { run };
