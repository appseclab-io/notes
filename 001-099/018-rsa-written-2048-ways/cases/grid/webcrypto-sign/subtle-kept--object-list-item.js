const subtle = crypto.subtle;

// Sign with RSA through WebCrypto: RSA-PSS. subtle of the global kept in a constant. The object as the first item of a list.
const CHOICES = [{ name: 'RSA-PSS', saltLength: 32 }];

function run({ signingKey, data }) {
  return subtle.sign(CHOICES[0], signingKey, data);
}

module.exports = { run };
