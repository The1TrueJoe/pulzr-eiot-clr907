// A stand-in for the stick's web server: its Digest login as its firmware
// checks it, and the settings it keeps. Written from the server's side, so a
// header the codec gets wrong is refused here as the stick refuses it.
const crypto = require('node:crypto');
const md5 = (t) => crypto.createHash('md5').update(t).digest('hex');

class Stick {
  constructor() {
    this.realm = 'Highwmg';
    this.nonce = 'a1b2c3d4e5f60718';
    this.login = { username: 'admin', password: 'admin' };
    this.settings = { ssid: 'EIOTCLUB-DEFB', bcast: '1', key: 'label-key', mode: 'ecmdetectos' };
    this.session = false;
    this.nc = 0;
    this.wifi = false;
    this.sets = [];
    // Its LAN, and whether the answer to moving it is lost as its link restarts.
    this.lan = '192.168.1.1';
    this.dropLanAnswer = false;
    // What the gateway answers ip.subnet.free with: the stick's own /24 when
    // nothing clashes (clash null), else this.
    this.free = '198.18.77.1';
    this.clash = '192.168.1.0/24 overlaps 192.168.0.0/16 (192.168.1.1 is a router on the way out)';
    this.asked = [];
    // Its Wi-Fi radio's settings page (uapxb_wlan_basic_settings), and each set of it.
    this.radio = { wlan_enable: '1', net_mode: '4', channel: '6', bandwidth: '1', max_clients: '10', ap_isolate: '0' };
    this.radioSets = [];
  }

  check(method, header) {
    const f = {};
    for (const m of (header || '').matchAll(/(\w+)=(?:"([^"]*)"|([^,\s]+))/g)) f[m[1]] = m[2] ?? m[3];
    const nc = parseInt(f.nc, 16);
    if (f.uri !== '/cgi/xml_action.cgi' || f.realm !== this.realm || f.nonce !== this.nonce || !(nc > this.nc)
        || !/^[0-9A-F]{8}$/.test(f.nc) || f.cnonce.length !== 16) return false;
    const ha1 = md5(`${this.login.username}:${this.realm}:${this.login.password}`);
    const want = md5(`${ha1}:${this.nonce}:${f.nc}:${f.cnonce}:${f.qop}:${md5(method + ':/cgi/xml_action.cgi')}`);
    if (f.response !== want) return false;
    this.nc = nc;
    return true;
  }

  answer(intent) {
    if (intent.op === 'ip.wifi.join') {
      const good = intent.ssid === this.settings.ssid && intent.key === this.settings.key;
      this.wifi = good;
      return good ? { ok: true, interface: 'pzjoin0', address: '192.168.11.101/24', window_s: 180 }
                  : { ok: false, error: 'the network was not found or refused the key' };
    }
    if (intent.op === 'ip.wifi.leave') { this.wifi = false; return { ok: true }; }
    if (intent.op === 'ip.subnet.free') {
      this.asked.push(intent.seed);
      if (!this.free) return { ok: true, subnet: '', address: '', mask: '' };
      const same = !this.clash;
      const at = same ? this.lan : this.free;
      return { ok: true, subnet: at.replace(/1$/, '0/24'), address: at, mask: '255.255.255.0', same,
               ...(same ? {} : { clash: this.clash }) };
    }
    if (intent.via === 'wifi' && !this.wifi) return { ok: false, error: 'not joined' };
    const [path, query = ''] = intent.path.split('?');
    const q = Object.fromEntries(new URLSearchParams(query));
    const ok = (body, headers = {}) => ({ ok: true, status: 200, headers, body });
    if (path === '/login.cgi' && !q.Action) {
      return ok('', { 'www-authenticate': `Digest realm="${this.realm}", nonce="${this.nonce}", qop="auth"`,
                      server: 'Mongoose/3.0' });
    }
    if (path === '/login.cgi') {
      const ha1 = md5(`${q.username}:${this.realm}:${this.login.password}`);
      const want = md5(`${ha1}:${this.nonce}:00000001:${q.cnonce}:${q.qop}:${md5('GET:/cgi/protected.cgi')}`);
      this.nc = 0;
      this.session = q.username === this.login.username && q.response === want
        && this.check('GET', intent.headers.Authorization);
      return ok(this.session ? 'HTTP/1.1 200 OK\nContent-Type: text/html\n' : 'HTTP/1.1 401 Unauthorized\n');
    }
    if (!this.session || !this.check(intent.method, intent.headers.Authorization)) {
      return ok('<RGW><login_status>UNAUTHORIZED</login_status></RGW>');
    }
    const enc = (t) => [...t].map((c) => c.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0')).join('');
    const tag = (n, body) => (body.match(new RegExp(`<${n}>([^<]*)</${n}>`)) || [])[1];
    if (q.method === 'get' && q.file === 'usbc') {
      return ok(`<RGW><usbc><usb_driver>18</usb_driver><mode>${this.settings.mode}</mode></usbc></RGW>`);
    }
    if (q.method === 'get' && q.file === 'uapxb_wlan_security_settings') {
      return ok(`<RGW><wlan_security><ssid>${enc(this.settings.ssid)}</ssid><ssid_bcast>${this.settings.bcast}`
        + `</ssid_bcast><mode>WPA2-PSK</mode><WPA2-PSK><key>${this.settings.key}</key></WPA2-PSK></wlan_security></RGW>`);
    }
    if (q.method === 'get' && q.file === 'uapxb_wlan_basic_settings') {
      return ok('<RGW><wlan_settings>' + Object.entries(this.radio).map(([k, v]) => `<${k}>${v}</${k}>`).join('')
        + '<first_channel>1</first_channel><last_channel>11</last_channel><only_20m>0</only_20m></wlan_settings></RGW>');
    }
    if (q.method === 'get' && q.file === 'status2') {
      return ok('<RGW><sysinfo><version_num>CLR907_V2_NA-V6.4.3y</version_num></sysinfo><wan>'
        + '<ICCID>8988228066600010001F</ICCID><wan_link_status>Connected</wan_link_status><network_name>1nce.net</network_name>'
        + '<roaming_network_name>T-Mobile</roaming_network_name><rssi>45</rssi><cellular><sim_status>0</sim_status>'
        + '<pin_status>0</pin_status><pdp_context_list><Item><ipv4>10.129.0.215</ipv4></Item></pdp_context_list>'
        + '</cellular></wan></RGW>');
    }
    if (q.method === 'get' && q.file === 'reset') { this.sets.push('reset'); return ok('<RGW/>'); }
    if (q.method === 'set') {
      if (!intent.body.startsWith('<?xml version="1.0" encoding="US-ASCII"?> <RGW>')) return { ok: true, status: 400 };
      const b = intent.body;
      this.sets.push(q.file);
      if (q.file === 'uapxb_wlan_security_settings') {
        const hex = tag('ssid', b);
        this.settings.ssid = hex.match(/.{4}/g).map((h) => String.fromCharCode(parseInt(h, 16))).join('');
        this.settings.bcast = tag('ssid_bcast', b);
        this.settings.key = tag('key', b);
      }
      if (q.file === 'admin') this.login = { username: tag('router_username', b), password: tag('router_password', b) };
      if (q.file === 'usbc') this.settings.mode = tag('mode', b);
      if (q.file === 'uapxb_wlan_basic_settings') {
        // As the stick's own page sends it: wlan_enable alone to switch off, all of them to switch on.
        const sent = Object.fromEntries([...b.matchAll(/<(\w+)>([^<]*)<\/\1>/g)].map((m) => [m[1], m[2]]));
        this.radioSets.push(sent);
        Object.assign(this.radio, sent);
      }
      if (q.file === 'lan') {
        this.lan = tag('ip', b);
        this.dhcp = [tag('start', b), tag('end', b), tag('mask', b)];
        if (this.dropLanAnswer) return { ok: false, error: 'the stick did not answer' };
      }
      return ok('<RGW/>');
    }
    return { ok: true, status: 404, body: '' };
  }
}

// One command to the end, as Pulzr runs it: called again with each round's answers.
function run(codec, stick, command, params = {}, device = {}) {
  const ip = { command, params, device: { address: stick.lan, name: 'Stick', eui: 'acc:5e1f', ...device }, results: [] };
  const kept = { login: [], wifi: [] };
  for (let i = 0; i < 30; i++) {
    const out = codec.encodeDownlink({ ip });
    if (out.login) kept.login.push(out.login);
    if (out.wifi) kept.wifi.push(out.wifi);
    if (out.data.status !== 'pending') return { ...out.data, kept, rounds: i };
    for (const intent of out.data.intents) ip.results.push(stick.answer(intent));
  }
  throw new Error('no end');
}

module.exports = { Stick, run };
