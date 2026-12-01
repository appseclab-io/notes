// The NIST category of the type of a key, for a report. It makes no key.
function category(type) {
  switch (type) {
    case 'ml-kem-512':
      return 1;
    case 'ml-kem-768':
      return 3;
    case 'ml-kem-1024':
      return 5;
    default:
      return 0;
  }
}

function run({ requested }) {
  return category(requested);
}

module.exports = { run };
