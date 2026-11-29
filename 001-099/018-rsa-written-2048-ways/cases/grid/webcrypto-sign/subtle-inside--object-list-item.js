// Sign with RSA through WebCrypto: RSA-PSS. subtle taken inside the function. The object as the first item of a list.
const CHOICES = [{ name: 'RSA-PSS', saltLength: 32 }];

function run({ signingKey, data }) {
  const { subtle } = crypto;
  return subtle.sign(CHOICES[0], signingKey, data);
}

module.exports = { run };
