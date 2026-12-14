const test = require('node:test');
const assert = require('node:assert');
const codec = require('./host.js');
const { Stick, run } = require('./stick.js');

const FRESH = { password: 'Pw7kQ2mR9xT4vB6n', wifi_key: 'Wk3hJ8pL5sD2fG9cV4bN7mQx', tag: '3fa1c2' };

test('status, over USB', () => {
  const r = run(codec, new Stick(), 'status');
  assert.equal(r.status, 'done');
  assert.deepEqual(r.data, { mode: 'router', connected: true, operator: 'T-Mobile', apn: '1nce.net',
    address: '10.129.0.215', signal: 45, sim_ready: true, iccid: '8988228066600010001', firmware: 'CLR907_V2_NA-V6.4.3y' });
  assert.deepEqual(r.state, r.data, 'what it is now, for its gateway\'s Backhaul');
});

test('adopt hides the network, and keeps each secret as the stick takes it', () => {
  const stick = new Stick();
  const r = run(codec, stick, 'stick.adopt', {}, { fresh: FRESH });
  assert.equal(r.status, 'done');
  assert.deepEqual(stick.settings, { ssid: 'pz-3fa1c2', bcast: '0', key: FRESH.wifi_key, mode: 'ecmdetectos' });
  assert.deepEqual(stick.login, { username: 'admin', password: FRESH.password });
  // The network in the round after its set, then the login: never ahead of the stick.
  assert.deepEqual(r.kept.wifi[0], { ssid: 'pz-3fa1c2', key: FRESH.wifi_key, security: 'psk2', hidden: true });
  assert.deepEqual(r.kept.login.at(-1), { username: 'admin', password: FRESH.password });
  assert.ok(!JSON.stringify(r.data).includes(FRESH.password) && !JSON.stringify(r.data).includes(FRESH.wifi_key));
  // Then every command signs in with the new login.
  const s = run(codec, stick, 'status', {}, { credentials: stick.login });
  assert.equal(s.status, 'done');
});

test('adopt moves the stick\'s LAN where the gateway says when its own clashes', () => {
  const stick = new Stick();
  const r = run(codec, stick, 'stick.adopt', {}, { fresh: FRESH });
  assert.equal(r.status, 'done');
  assert.deepEqual(stick.asked, ['acc:5e1f'], 'seeded by the accessory\'s key');
  assert.equal(stick.lan, '198.18.77.1');
  assert.deepEqual(stick.dhcp, ['198.18.77.100', '198.18.77.200', '255.255.255.0']);
  assert.deepEqual([r.data.lan, r.data.moved, r.data.clash], ['198.18.77.1', true, stick.clash]);
  assert.equal(stick.sets.at(-1), 'lan', 'the last thing it is told: the link restarts after');
});

test('adopt leaves a LAN nothing clashes with, without signing in again', () => {
  const stick = new Stick();
  stick.clash = null;
  const r = run(codec, stick, 'stick.adopt', {}, { fresh: FRESH });
  assert.equal(r.status, 'done');
  assert.equal(stick.lan, '192.168.1.1');
  assert.ok(!stick.sets.includes('lan'));
  assert.deepEqual([r.data.lan, r.data.moved], ['192.168.1.1', false]);
  const n = run(codec, new Stick(), 'stick.adopt', {}, { fresh: FRESH }).rounds;
  assert.ok(r.rounds < n, `${r.rounds} rounds, not ${n}`);
});

test('its answer lost as the link restarts, adoption is still done', () => {
  const stick = new Stick();
  stick.dropLanAnswer = true;
  const r = run(codec, stick, 'stick.adopt', {}, { fresh: FRESH });
  assert.equal(r.status, 'done');
  assert.equal(stick.lan, '198.18.77.1');
});

test('no subnet from the gateway fails adoption, with the secrets kept', () => {
  const stick = new Stick();
  stick.free = '';
  const r = run(codec, stick, 'stick.adopt', {}, { fresh: FRESH });
  assert.equal(r.status, 'failed');
  assert.match(r.error, /no subnet/);
  assert.deepEqual(r.kept.login.at(-1), { username: 'admin', password: FRESH.password });
});

test('lan.check asks the gateway, and signs in only to move', () => {
  const stick = new Stick();
  stick.clash = null;
  stick.login.password = 'adopted';
  const creds = { username: 'admin', password: 'adopted' };
  const quiet = run(codec, stick, 'lan.check', {}, { credentials: creds });
  assert.deepEqual([quiet.status, quiet.rounds, quiet.data.moved], ['done', 1, false]);
  assert.equal(stick.session, false, 'never signed in');
  stick.clash = '192.168.1.0/24 overlaps 192.168.1.0/24 (routed out of wlan0)';
  const moved = run(codec, stick, 'lan.check', {}, { credentials: creds });
  assert.deepEqual([moved.status, moved.data.lan, moved.data.moved], ['done', '198.18.77.1', true]);
  assert.equal(stick.lan, '198.18.77.1');
  assert.equal(run(codec, stick, 'lan.check', { over: 'wifi' }, { credentials: creds }).status, 'failed');
});

test('adopt with the factory login refused says so', () => {
  const stick = new Stick();
  stick.login.password = 'changed';
  const r = run(codec, stick, 'stick.adopt', {}, { fresh: FRESH });
  assert.equal(r.status, 'failed');
  assert.equal(r.reason, 'invalid');
  assert.match(r.error, /refused its login/);
  const p = run(codec, stick, 'stick.adopt', { password: 'changed' }, { fresh: FRESH });
  assert.equal(p.status, 'done', 'its admin password as a param');
});

test('MBIM over USB, then reached over its Wi-Fi', () => {
  const stick = new Stick();
  run(codec, stick, 'stick.adopt', {}, { fresh: FRESH });
  const m = run(codec, stick, 'usb.mode', { mode: 'mbim' }, { credentials: stick.login });
  assert.deepEqual(m.data, { mode: 'mbim', was: 'ecmdetectos', restarting: true });
  assert.equal(stick.settings.mode, 'mbim');
  // In MBIM the only way in is its network, which Pulzr fills in from its store.
  const ip = { command: 'status', params: { over: 'wifi' }, device: { credentials: stick.login }, results: [] };
  const first = codec.encodeDownlink({ ip }).data.intents[0];
  assert.deepEqual(first, { op: 'ip.wifi.join', network: 'device', window_s: 180, label: 'join' });
  const back = run(codec, { answer: (i) => stick.answer(i.op === 'ip.wifi.join'
    ? { ...i, ssid: stick.settings.ssid, key: stick.settings.key } : i) }, 'status', { over: 'wifi' },
  { credentials: stick.login });
  assert.equal(back.status, 'done');
  assert.equal(back.data.mode, 'mbim');
  assert.equal(stick.wifi, false, 'left the network');
  const r = run(codec, { answer: (i) => stick.answer(i.op === 'ip.wifi.join'
    ? { ...i, ssid: stick.settings.ssid, key: stick.settings.key } : i) }, 'usb.mode', { mode: 'router', over: 'wifi' },
  { credentials: stick.login });
  assert.equal(r.status, 'done');
  assert.equal(stick.settings.mode, 'ecmdetectos');
});

test('a stick still on its label key is joined with it', () => {
  const stick = new Stick();
  const r = run(codec, stick, 'stick.adopt', { over: 'wifi', ssid: 'EIOTCLUB-DEFB', key: 'label-key' }, { fresh: FRESH });
  assert.equal(r.status, 'done');
  assert.equal(stick.settings.ssid, 'pz-3fa1c2');
  assert.equal(r.kept.wifi[0].ssid, 'pz-3fa1c2', 'kept the round it was set, before the login');
});

test('a new Wi-Fi key keeps the name', () => {
  const stick = new Stick();
  run(codec, stick, 'stick.adopt', {}, { fresh: FRESH });
  const r = run(codec, stick, 'wifi.rotate', {}, { credentials: stick.login, fresh: { ...FRESH, wifi_key: 'N3wKeyN3wKeyN3wKeyN3wKey' } });
  assert.equal(r.status, 'done');
  assert.deepEqual(stick.settings, { ssid: 'pz-3fa1c2', bcast: '0', key: 'N3wKeyN3wKeyN3wKeyN3wKey', mode: 'ecmdetectos' });
  assert.equal(r.kept.wifi.at(-1).key, 'N3wKeyN3wKeyN3wKeyN3wKey');
});

test('reboot, and an unknown command', () => {
  const stick = new Stick();
  assert.deepEqual(run(codec, stick, 'stick.reboot').data, { restarting: true });
  assert.deepEqual(stick.sets, ['reset']);
  assert.equal(run(codec, stick, 'nope').reason, 'unknown');
});

