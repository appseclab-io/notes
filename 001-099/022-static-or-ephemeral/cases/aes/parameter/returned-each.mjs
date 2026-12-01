async function seal(key, message) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  return crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, message);
}

async function newKey(keyBytes) {
  return await crypto.subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']);
}

export async function main(messages, supply) {
  for (const message of messages) {
    const key = await newKey(supply());
    await seal(key, message);
  }
}
