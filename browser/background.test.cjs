// Run with node --test browser/background.test.cjs. Only the Chrome APIs
// are stubbed. Keep this file outside the directory shipped to browsers.
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { test } = require('node:test');
const vm = require('node:vm');

test('failed requests respect the host limit and keep the page itself', async () => {
  const listeners = {};
  const event = (name) => ({ addListener: (fn) => { listeners[name] = fn; } });
  const chrome = {
    storage: { session: { get: async () => ({}) } },
    webRequest: { onBeforeRequest: event('before'), onErrorOccurred: event('error') },
    tabs: { onRemoved: event('remove') },
    runtime: { id: 'test', onMessage: event('message') },
    action: { setBadgeText: async () => {}, setBadgeBackgroundColor: async () => {} },
  };
  vm.runInNewContext(readFileSync(join(__dirname, 'extension/background.js'), 'utf8'), {
    chrome, URL, setTimeout: () => 1,
  });
  const read = () => new Promise((resolve) =>
    listeners.message({ tabId: 1 }, { id: 'test' }, resolve));
  const failed = (i) => ({
    tabId: 1, url: 'https://cdn' + i + '.example/file', error: 'net::ERR_CONNECTION_RESET',
  });

  listeners.before({ tabId: 1, url: 'https://page.example/', type: 'main_frame' });
  await read();
  for (let i = 0; i < 299; i++) listeners.before(failed(i));
  listeners.error(failed(0));
  listeners.error(failed(299));
  const first = await read();
  assert.equal(Object.keys(first.hosts).length, 300);
  assert.ok(first.hosts['page.example']);
  assert.ok(first.hosts['cdn0.example'].err);
  assert.ok(first.hosts['cdn299.example'].err);

  for (let i = 300; i < 610; i++) listeners.error(failed(i));
  const last = await read();
  assert.equal(Object.keys(last.hosts).length, 300);
  assert.ok(last.hosts[last.top]);
  assert.ok(last.hosts['cdn609.example'].err);
});
