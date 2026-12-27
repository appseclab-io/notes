// The NIST category of the type of a key, for a report. It makes no key.
function category(type) {
  switch (type) {
    case 'slh-dsa-sha2-128s':
      return 1;
    case 'slh-dsa-sha2-128f':
      return 1;
    case 'slh-dsa-sha2-192s':
      return 3;
    case 'slh-dsa-sha2-192f':
      return 3;
    case 'slh-dsa-sha2-256s':
      return 5;
    case 'slh-dsa-sha2-256f':
      return 5;
    case 'slh-dsa-shake-128s':
      return 1;
    case 'slh-dsa-shake-128f':
      return 1;
    case 'slh-dsa-shake-192s':
      return 3;
    case 'slh-dsa-shake-192f':
      return 3;
    case 'slh-dsa-shake-256s':
      return 5;
    case 'slh-dsa-shake-256f':
      return 5;
    default:
      return 0;
  }
}

function run({ requested }) {
  return category(requested);
}

module.exports = { run };
