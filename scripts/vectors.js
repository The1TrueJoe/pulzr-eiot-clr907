// Writes tests.json, Pulzr's test vectors for this codec (Pulzr docs, Device
// types, "An IP codec's vectors"): each command run against the stand-in stick,
// with every answer it gave, in order, and what came out. pulzr-codec runs
// them in GitHub Actions, and Pulzr deploys a push when they pass. Run it after
// the codec or the stand-in changes: npm run vectors.
const fs = require('node:fs');
const path = require('node:path');
const codec = require('../test/host.js');
const { Stick } = require('../test/stick.js');

const FRESH = { password: 'Pw7kQ2mR9xT4vB6n', wifi_key: 'Wk3hJ8pL5sD2fG9cV4bN7mQx', tag: '3fa1c2' };

function record(stick, command, device) {
  const ip = { command, params: {}, device: { address: stick.lan, name: 'Stick', eui: 'acc:5e1f', ...device }, results: [], memo: null };
  let login = null, wifi = null;
  for (let i = 0; i < 40; i++) {
    const out = codec.encodeDownlink({ ip });
    if (out.memo != null) ip.memo = out.memo;
    if (out.login) login = out.login;
    if (out.wifi) wifi = out.wifi;
    if (out.data.status !== 'pending') return { results: ip.results, answer: out.data, login, wifi, device: ip.device };
    for (const intent of out.data.intents) ip.results.push(stick.answer(intent));
  }
  throw new Error('no end');
}

const vectors = [];
{
  const r = record(new Stick(), 'status', {});
  vectors.push({ name: 'status, over USB', command: 'status', device: r.device, results: r.results,
    expect: { status: 'done', data: r.answer.data, state: r.answer.state, login: null, wifi: null } });
}
{
  const stick = new Stick();
  stick.clash = null;
  const r = record(stick, 'stick.adopt', { fresh: FRESH });
  vectors.push({ name: 'adopt, its LAN clashing with nothing', command: 'stick.adopt', device: r.device, results: r.results,
    expect: { status: 'done', data: { lan: '192.168.1.1', moved: false }, login: r.login, wifi: r.wifi } });
}
{
  const stick = new Stick();
  const r = record(stick, 'stick.adopt', { fresh: FRESH });
  vectors.push({ name: 'adopt, its LAN moved off a clash', command: 'stick.adopt', device: r.device, results: r.results,
    expect: { status: 'done', data: { lan: '198.18.77.1', moved: true, clash: stick.clash }, login: r.login, wifi: r.wifi } });
}
for (const v of vectors) console.error(v.name, v.results.length, 'answers', JSON.stringify(v.expect.data));
fs.writeFileSync(path.join(__dirname, '..', 'tests.json'), JSON.stringify(vectors, null, 2) + '\n');
