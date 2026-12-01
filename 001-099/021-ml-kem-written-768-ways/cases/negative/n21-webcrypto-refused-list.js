// The WebCrypto names this page no longer offers.
const REFUSED = ['ML-KEM-512', 'ML-KEM-768'];

function run({ requested }) {
  if (REFUSED.includes(requested)) throw new Error('refused');
  return crypto.subtle.generateKey({ name: 'ML-KEM-1024' }, false, ['encapsulateBits', 'decapsulateBits']);
}

module.exports = { run };
