async function seal(key, message) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  return crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, message);
}

let current;

async function setUp(keyBytes) {
  current = await crypto.subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']);
}

async function send(message) {
  return seal(current, message);
}

export async function main(messages, supply) {
  await setUp(supply());
  for (const message of messages) {
    await send(message);
  }
}
