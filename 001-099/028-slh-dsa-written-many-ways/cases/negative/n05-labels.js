// What the settings screen shows for each name.
const LABELS = { 'slh-dsa-sha2-128s': 'category 1', 'slh-dsa-sha2-128f': 'category 1', 'slh-dsa-sha2-192s': 'category 3', 'slh-dsa-sha2-192f': 'category 3', 'slh-dsa-sha2-256s': 'category 5', 'slh-dsa-sha2-256f': 'category 5', 'slh-dsa-shake-128s': 'category 1', 'slh-dsa-shake-128f': 'category 1', 'slh-dsa-shake-192s': 'category 3', 'slh-dsa-shake-192f': 'category 3', 'slh-dsa-shake-256s': 'category 5', 'slh-dsa-shake-256f': 'category 5' };

function run() {
  return Object.keys(LABELS).map((name) => `${name}: ${LABELS[name]}`);
}

module.exports = { run };
