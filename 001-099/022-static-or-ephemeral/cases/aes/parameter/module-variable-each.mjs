async function seal(key, message) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  return crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, message);
}

let current;

async function send(message, keyBytes) {
  current = await crypto.subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']);
  return seal(current, message);
}

export async function main(messages, supply) {
  for (const message of messages) {
    await send(message, supply());
  }
}
