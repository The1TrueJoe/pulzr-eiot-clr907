// EIOT Club CLR907 USB LTE stick, a gateway accessory: part of the gateway it
// is plugged into, driven by Pulzr through it (Pulzr docs, "Gateway
// accessories").
//
// The stick runs its own web server at its LAN's first address, 192.168.1.1 out
// of the box. A gateway reaches it two ways, and every command takes "over" to
// say which:
//
//   usb   its router mode (ECM): the stick is the gateway's USB uplink and
//         that uplink's router is the stick (PulzrOS [ip] accessory, and the
//         address Pulzr has for it, from the gateway's USB report).
//   wifi  its modem mode (MBIM): USB carries only the modem, so the gateway
//         joins the stick's own hidden Wi-Fi for the round (ip.wifi.join,
//         its network from Pulzr's store) and leaves at the end.
//
// Every request after the login carries the stick's Digest header, worked out
// the way its own web UI does (base.js getAuthHeader): HA1 over the realm,
// HA2 over "<METHOD>:/cgi/xml_action.cgi" whatever the request's path, an
// 8-digit upper-case hex count that starts at 1 with the login, and a
// 16-character cnonce. The codec has no randomness, so the cnonce is a digest
// of the nonce and the count: the stick only needs it to differ.
//
// Adopting sets what Pulzr made for the run ("device.fresh") on the stick: a
// hidden network named pz-<tag> with a new key, then a new admin password.
// Each is given back ("wifi", "login") as soon as the stick took it, so a
// later step that fails never leaves the stick on secrets nobody kept. Over
// USB it then asks the gateway whether the stick's LAN clashes with a network
// around it, and moves the LAN if so (moveLan below); lan.check asks the same
// again when Pulzr sees the gateway's uplinks change.

var REALM_PATH = '/cgi/xml_action.cgi';
var XML_HEAD = '<?xml version="1.0" encoding="US-ASCII"?> ';
var FACTORY = {username: 'admin', password: 'admin'};

function hex(bytes) {
  var s = '';
  for (var i = 0; i < bytes.length; i++) s += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
  return s;
}

function md5(text) {
  return hex(pulzr.md5(text));
}

function count(n) {
  var h = n.toString(16).toUpperCase();
  return '00000000'.substr(h.length) + h;
}

// The stick's SSID encoding (base.js UniEncode): four hex digits a character.
function uniEncode(text) {
  var out = '';
  for (var i = 0; i < text.length; i++) {
    var h = text.charCodeAt(i).toString(16).toUpperCase();
    out += '0000'.substr(h.length) + h;
  }
  return out;
}

function uniDecode(text) {
  var out = '';
  for (var i = 0; i + 4 <= text.length; i += 4) out += String.fromCharCode(parseInt(text.substr(i, 4), 16));
  return out;
}

function escapeXml(text) {
  return String(text).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

// {wlan_security: {ssid: 'x'}} -> <RGW><wlan_security><ssid>x</ssid></wlan_security></RGW>
function rgw(tree) {
  function walk(node) {
    var s = '';
    for (var k in node) {
      var v = node[k];
      s += '<' + k + '>' + (typeof v === 'object' ? walk(v) : escapeXml(v)) + '</' + k + '>';
    }
    return s;
  }
  return XML_HEAD + walk({RGW: tree});
}

function challenge(result) {
  var h = (result.headers || {})['www-authenticate'] || '';
  function value(name) {
    var m = new RegExp(name + '="([^"]*)"').exec(h);
    return m ? m[1] : null;
  }
  if (h.indexOf('Digest') !== 0) return null;
  return {realm: value('realm'), nonce: value('nonce'), qop: value('qop') || 'auth'};
}

// The text of RGW>path>to>leaf in an answer, or null.
function find(doc, path) {
  var node = doc;
  for (var i = 0; i < path.length && node; i++) {
    var next = null;
    for (var j = 0; j < (node.children || []).length; j++) {
      if (node.children[j].local === path[i]) { next = node.children[j]; break; }
    }
    node = next;
  }
  return node ? node.text : null;
}

function parse(result) {
  try {
    return pulzr.xml(result.body || '');
  } catch (e) {
    return null;
  }
}

function failed(error, reason) {
  return {data: {status: 'failed', error: error, reason: reason || 'error'}};
}

// One command as a list of steps. Each step makes its intent from what the
// earlier ones answered; the codec is called again with each answer, walks
// the steps from the start, and asks for the first with none.
function Session(ip) {
  var over = (ip.params && ip.params.over) || 'usb';
  var creds = (ip.device && ip.device.credentials) || null;
  if (ip.params && ip.params.password) creds = {username: (creds && creds.username) || 'admin', password: ip.params.password};
  this.ip = ip;
  this.over = over;
  this.login = creds || FACTORY;
  this.results = ip.results || [];
  this.steps = [];
  this.auth = null;
  this.nc = 1;
}

Session.prototype.http = function (method, path, opts) {
  var intent = {op: 'ip.http', method: method, path: path, timeout_ms: 15000};
  if (this.over === 'wifi') intent.via = 'wifi';
  for (var k in opts || {}) intent[k] = opts[k];
  return intent;
};

Session.prototype.digest = function (method) {
  var a = this.auth, nc = count(this.nc++);
  var cnonce = md5(a.nonce + ':' + nc).substr(0, 16);
  var ha1 = md5(this.login.username + ':' + a.realm + ':' + this.login.password);
  var ha2 = md5(method + ':' + REALM_PATH);
  var response = md5(ha1 + ':' + a.nonce + ':' + nc + ':' + cnonce + ':' + a.qop + ':' + ha2);
  return 'Digest username="' + this.login.username + '", realm="' + a.realm + '", nonce="' + a.nonce +
    '", uri="' + REALM_PATH + '", response="' + response + '", qop=' + a.qop + ', nc=' + nc +
    ', cnonce="' + cnonce + '"';
};

Session.prototype.loginUrl = function () {
  var a = this.auth;
  var cnonce = md5(a.nonce + ':login').substr(0, 16);
  var ha1 = md5(this.login.username + ':' + a.realm + ':' + this.login.password);
  var response = md5(ha1 + ':' + a.nonce + ':00000001:' + cnonce + ':' + a.qop + ':' + md5('GET:/cgi/protected.cgi'));
  return '/login.cgi?Action=Digest&username=' + encodeURIComponent(this.login.username) + '&realm=' +
    encodeURIComponent(a.realm) + '&nonce=' + a.nonce + '&response=' + response + '&qop=' + a.qop +
    '&cnonce=' + cnonce;
};

// The steps every command starts with: on the stick's network, then signed in.
Session.prototype.open = function () {
  var s = this;
  if (s.over === 'wifi') {
    var ssid = s.ip.params && s.ip.params.ssid, key = s.ip.params && s.ip.params.key;
    s.steps.push(function () {
      return ssid ? {op: 'ip.wifi.join', ssid: ssid, key: key, hidden: false, security: key ? 'psk2' : 'none',
                     window_s: 180, label: 'join'}
                  : {op: 'ip.wifi.join', network: 'device', window_s: 180, label: 'join'};
    });
  }
  s.signIn();
};

// The challenge and the login, again after the admin password changes: the
// stick checks each request against the password it has now.
Session.prototype.signIn = function (login) {
  var s = this;
  s.steps.push(function () {
    if (login) s.login = login;
    return s.http('GET', '/login.cgi', {label: 'challenge'});
  },
    function (r) {
      s.auth = challenge(r[r.length - 1]);
      if (!s.auth) return failed('the stick did not ask for a Digest login', 'unknown');
      return s.http('GET', s.loginUrl(), {headers: {Authorization: s.digest('GET')}, label: 'login'});
    },
    function (r) {
      if ((r[r.length - 1].body || '').indexOf('200 OK') < 0) {
        return failed("the stick refused its login: set its Device Login, or adopt it with its admin password",
                      'invalid');
      }
      return null;
    });
};

// The steps from "from" on, as they are now, ask nothing while skip() says so.
Session.prototype.skipFrom = function (from, skip) {
  for (var i = from; i < this.steps.length; i++) {
    (function (steps, i, step) {
      steps[i] = function (r) { return skip() ? null : step(r); };
    })(this.steps, i, this.steps[i]);
  }
};

Session.prototype.get = function (file) {
  var s = this;
  s.steps.push(function () {
    return s.http('GET', '/xml_action.cgi?method=get&module=duster&file=' + file,
                  {headers: {Authorization: s.digest('GET')}, label: 'get ' + file});
  });
};

Session.prototype.set = function (file, tree) {
  var s = this;
  s.steps.push(function () {
    return s.http('POST', '/xml_action.cgi?method=set&module=duster&file=' + file,
                  {headers: {Authorization: s.digest('POST'), 'Content-Type': 'text/xml'}, body: rgw(tree),
                   label: 'set ' + file});
  });
};

Session.prototype.close = function () {
  if (this.over === 'wifi') this.steps.push(function () { return {op: 'ip.wifi.leave', label: 'leave'}; });
};

// Walk the steps against the answers so far. A step answers an intent, a
// failure, or null (a check that passed and asks nothing).
Session.prototype.run = function (done) {
  var r = this.results, asked = 0;
  for (var i = 0; i < this.steps.length; i++) {
    var out = this.steps[i](r.slice(0, asked));
    if (out === null) continue;
    if (out.data) return out;
    if (asked < r.length) {
      var got = r[asked++];
      // A step that ends the stick's own link (its LAN moving) may not see
      // its answer; what follows reads the stick afresh.
      if (!got.ok && this.steps[i].mayDrop) continue;
      if (!got.ok) return failed(got.error || 'a request failed', 'undeliverable');
      // The settings API answers 200; the login pages are read for what they say.
      if (out.op === 'ip.http' && out.path.indexOf('/xml_action.cgi') === 0 && got.status !== 200) {
        return failed(out.label + ': HTTP ' + got.status);
      }
      if (out.op === 'ip.http' && /<login_status>(UNAUTHORIZED|KICKOFF)</.test(got.body || '')) {
        return failed(out.label + ': the stick ended the session', 'invalid');
      }
      continue;
    }
    return {data: {status: 'pending', intents: [out]}};
  }
  return done(r);
};

// The answer to the step at "index" among the answered ones, when it is the
// newest: what a codec gives back once, in the call right after the stick
// took it.
function newest(results, index) {
  return results.length === index + 1;
}

// The stick's LAN out of the box (192.168.1.0/24) is as often the site's own,
// and its subnet is a connected route on the gateway, which would shadow the
// site's network of the same prefix. The gateway knows what it can see of
// the networks around it (ip.subnet.free): the stick stays where it is when
// nothing clashes, and otherwise moves where the gateway says. The stick
// restarts its link to take it, and the gateway's next lease and USB report
// tell Pulzr where it is.
function moveLan(s) {
  var lan = null;
  s.steps.push(function () { return {op: 'ip.subnet.free', seed: s.ip.device.eui || '', label: 'subnet'}; });
  s.steps.push(function (r) {
    var got = r[r.length - 1];
    if (!/^\d{1,3}\.\d{1,3}\.\d{1,3}\.1$/.test(got.address || '')) {
      return failed('the gateway named no subnet for the stick');
    }
    lan = {address: got.address, moved: !got.same, clash: got.clash || null};
    return null;
  });
  return function () { return lan; };
}

// The stick told its new LAN: the last thing it hears, since it restarts its
// link to take it. Steps before it that `skip()` says to pass ask nothing.
function setLan(s, lan) {
  var set = function () {
    var l = lan();
    if (!l || !l.moved) return null;
    var net = l.address.replace(/\.1$/, '');
    return s.http('POST', '/xml_action.cgi?method=set&module=duster&file=lan',
                  {headers: {Authorization: s.digest('POST'), 'Content-Type': 'text/xml'}, label: 'set lan',
                   timeout_ms: 20000,
                   body: rgw({lan: {dhcp: {status: 1, start: net + '.100', end: net + '.200', lease_time: 86400},
                                    dhcpv6server: 0, ip: l.address, mask: '255.255.255.0'}})});
  };
  set.mayDrop = true;
  s.steps.push(set);
}

function lanData(lan, before) {
  var l = lan();
  return l ? {lan: l.address, moved: l.moved, clash: l.clash} : {lan: before, moved: false, clash: null};
}

function adopt(ip) {
  var s = new Session(ip), f = ip.device.fresh;
  var ssid = 'pz-' + f.tag;
  s.open();
  s.set('uapxb_wlan_security_settings', {wlan_security: {
    ssid: uniEncode(ssid), ssid_bcast: 0, mode: 'WPA2-PSK', 'WPA2-PSK': {key: f.wifi_key}}});
  s.set('admin', {management: {router_username: s.login.username, router_password: f.password}});
  // Over its Wi-Fi (a stick already in MBIM) it has no LAN on the gateway.
  var lan = function () { return null; };
  if (s.over === 'usb') {
    lan = moveLan(s);
    var signedIn = s.steps.length;
    s.signIn({username: s.login.username, password: f.password});
    s.skipFrom(signedIn, function () { var l = lan(); return l && !l.moved; });
    setLan(s, lan);
  }
  s.close();
  var out = s.run(function () {
    return {data: {status: 'done', data: Object.assign({ssid: ssid, hidden: true, over: s.over}, lanData(lan, ip.device.address))},
            login: {username: s.login.username, password: f.password},
            wifi: {ssid: ssid, key: f.wifi_key, security: 'psk2', hidden: true}};
  });
  // Kept as the stick takes each: the network once its set is answered (the
  // third answer over USB: challenge, login, set; one more after a join),
  // the login once its own is.
  var r = ip.results || [], base = s.over === 'wifi' ? 3 : 2;
  if (out.data.status === 'pending' && newest(r, base)) {
    out.wifi = {ssid: ssid, key: f.wifi_key, security: 'psk2', hidden: true};
  }
  if (out.data.status === 'pending' && newest(r, base + 1)) {
    out.login = {username: s.login.username, password: f.password};
  }
  return out;
}

// After an uplink changes, a subnet that was clear may not be: asked by Pulzr
// (the accessory's `subnet` command). Signs in only when the stick must move.
function lanCheck(ip) {
  var s = new Session(ip);
  if (s.over !== 'usb') return failed('the stick\'s LAN is reached over USB', 'invalid');
  var lan = moveLan(s), from = s.steps.length;
  s.signIn();
  s.skipFrom(from, function () { var l = lan(); return l && !l.moved; });
  setLan(s, lan);
  return s.run(function () {
    return {data: {status: 'done', data: lanData(lan, ip.device.address)}};
  });
}

function usbMode(ip) {
  var mode = ip.params.mode === 'mbim' ? 'mbim' : 'ecmdetectos';
  var s = new Session(ip);
  s.open();
  // In MBIM its Wi-Fi is the only way in: a stick whose radio is off would
  // leave nothing to reach it by.
  if (mode === 'mbim' && s.over === 'usb') {
    s.get('uapxb_wlan_basic_settings');
    s.steps.push(function (r) {
      var doc = parse(r[r.length - 1]);
      if (doc && find(doc, ['wlan_settings', 'wlan_enable']) === '0') {
        return failed('its Wi-Fi radio is off, and in MBIM that is the only way in: turn the radio on first',
                      'invalid');
      }
      return null;
    });
  }
  s.get('usbc');
  s.set('usbc', {usbc: {mode: mode}});
  // The stick restarts into the new mode as it takes it, so the answer may
  // never come: its USB LAN (or Wi-Fi) goes with it.
  s.steps[s.steps.length - 1].mayDrop = true;
  s.close();
  return s.run(function (r) {
    var before = parse(r[r.length - (s.over === 'wifi' ? 3 : 2)]);
    return {data: {status: 'done', data: {mode: ip.params.mode, was: before ? find(before, ['usbc', 'mode']) : null,
                                          restarting: true}}};
  });
}

function rotate(ip) {
  var s = new Session(ip), f = ip.device.fresh, current = null;
  s.open();
  s.get('uapxb_wlan_security_settings');
  s.steps.push(function (r) {
    var doc = parse(r[r.length - 1]);
    current = doc ? uniDecode(find(doc, ['wlan_security', 'ssid']) || '') : '';
    if (!current) return failed('the stick did not say its network name');
    return null;
  });
  s.steps.push(function () {
    return s.http('POST', '/xml_action.cgi?method=set&module=duster&file=uapxb_wlan_security_settings',
                  {headers: {Authorization: s.digest('POST'), 'Content-Type': 'text/xml'}, label: 'set key',
                   body: rgw({wlan_security: {ssid: uniEncode(current), ssid_bcast: 0, mode: 'WPA2-PSK',
                                              'WPA2-PSK': {key: f.wifi_key}}})});
  });
  s.close();
  var out = s.run(function () {
    return {data: {status: 'done', data: {ssid: current, hidden: true}},
            wifi: {ssid: current, key: f.wifi_key, security: 'psk2', hidden: true}};
  });
  var r = ip.results || [], at = s.over === 'wifi' ? 4 : 3;
  if (out.data.status === 'pending' && newest(r, at)) {
    out.wifi = {ssid: current, key: f.wifi_key, security: 'psk2', hidden: true};
  }
  return out;
}

// The SIM's ICCID as the stick's home page shows it: 20 digits ending in F
// (the card's padding) cut to 19. Pulzr binds its gateway's SIM to it, which
// the gateway cannot read through a stick in router mode.
function iccid(v) {
  if (typeof v !== 'string') return null;
  v = v.trim();
  if (v.length === 20 && /[Ff]$/.test(v)) v = v.slice(0, 19);
  return /^[0-9]{18,22}$/.test(v) ? v : null;
}

function status(ip) {
  var s = new Session(ip);
  s.open();
  s.get('usbc');
  s.get('status2');
  s.get('uapxb_wlan_basic_settings');
  s.close();
  return s.run(function (r) {
    var off = s.over === 'wifi' ? 1 : 0;
    var now;
    var usbc = parse(r[r.length - 3 - off]), st = parse(r[r.length - 2 - off]), wl = parse(r[r.length - 1 - off]);
    var radio = wl ? find(wl, ['wlan_settings', 'wlan_enable']) : null;
    var mode = usbc ? find(usbc, ['usbc', 'mode']) : null;
    function at(path) { return st ? find(st, path) : null; }
    var signal = parseInt(at(['wan', 'rssi']), 10);
    // sim_status 0 with pin_status 0 is a ready SIM (panel.js); 1 is none.
    now = {
      mode: mode === 'mbim' ? 'mbim' : mode ? 'router' : null,
      connected: at(['wan', 'wan_link_status']) === 'Connected',
      operator: at(['wan', 'roaming_network_name']) || at(['wan', 'network_name']),
      apn: at(['wan', 'network_name']),
      address: at(['wan', 'cellular', 'pdp_context_list', 'Item', 'ipv4']),
      signal: isNaN(signal) ? null : signal,
      sim_ready: at(['wan', 'cellular', 'sim_status']) === '0' && at(['wan', 'cellular', 'pin_status']) === '0',
      iccid: iccid(at(['wan', 'ICCID'])),
      firmware: st ? find(st, ['sysinfo', 'version_num']) : null,
      wifi_radio: radio === null ? null : radio === '1'};
    // `state`: what its gateway's Backhaul shows of it (device.json facts).
    return {data: {status: 'done', data: now, state: now}};
  });
}

// Its Wi-Fi radio off, or back on. A stick that is its gateway's USB uplink
// needs no hotspot, and an access point on 2.4 GHz beside the gateway's own
// Bluetooth is one more thing on the band. Over USB only, and never in MBIM,
// where its Wi-Fi is the only way in. Back on, the radio gets the settings it
// had, as its own page sends them: the stick takes all of them together.
var RADIO = ['net_mode', 'channel', 'bandwidth', 'max_clients', 'ap_isolate'];

function wifiRadio(ip) {
  var on = ip.params.on === true, s = new Session(ip), was = null;
  if (typeof ip.params.on !== 'boolean') return failed('on is true or false', 'invalid');
  if (s.over !== 'usb') return failed('its radio is switched over USB, not over the Wi-Fi it switches', 'invalid');
  s.open();
  s.get('usbc');
  s.steps.push(function (r) {
    var doc = parse(r[r.length - 1]);
    if (doc && find(doc, ['usbc', 'mode']) === 'mbim') {
      return failed('it is in MBIM, where its Wi-Fi is the only way in', 'invalid');
    }
    return null;
  });
  if (on) {
    s.get('uapxb_wlan_basic_settings');
    s.steps.push(function (r) {
      was = parse(r[r.length - 1]);
      return was ? null : failed('the stick did not say its Wi-Fi settings');
    });
  }
  s.steps.push(function () {
    var w = {wlan_enable: on ? 1 : 0};
    for (var i = 0; on && i < RADIO.length; i++) {
      var v = find(was, ['wlan_settings', RADIO[i]]);
      if (v !== null && v !== '') w[RADIO[i]] = v;
    }
    // The stick restarts its radio to take it, which its own page waits 20 s for.
    return s.http('POST', '/xml_action.cgi?method=set&module=duster&file=uapxb_wlan_basic_settings',
                  {headers: {Authorization: s.digest('POST'), 'Content-Type': 'text/xml'}, timeout_ms: 20000,
                   body: rgw({wlan_settings: w}), label: on ? 'radio on' : 'radio off'});
  });
  return s.run(function () { return {data: {status: 'done', data: {wifi_radio: on}}}; });
}

function reboot(ip) {
  var s = new Session(ip);
  s.open();
  s.get('reset');
  s.close();
  return s.run(function () { return {data: {status: 'done', data: {restarting: true}}}; });
}

var COMMANDS = {'stick.adopt': adopt, 'usb.mode': usbMode, 'wifi.rotate': rotate, 'status': status,
                'stick.reboot': reboot, 'lan.check': lanCheck, 'wifi.radio': wifiRadio};

function encodeDownlink(input) {
  var ip = input.ip, fn = COMMANDS[ip.command];
  if (!fn) return failed('no command ' + ip.command, 'unknown');
  ip.params = ip.params || {};
  if (ip.params.over && ip.params.over !== 'usb' && ip.params.over !== 'wifi') return failed('over is usb or wifi', 'invalid');
  if ((ip.command === 'stick.adopt' || ip.command === 'wifi.rotate') && !(ip.device && ip.device.fresh)) {
    return failed('this Pulzr gives no fresh secrets to codecs', 'unknown');
  }
  return fn(ip);
}

function decodeUplink(input) {
  return {data: {}};
}

if (typeof module !== 'undefined') module.exports = {encodeDownlink: encodeDownlink, decodeUplink: decodeUplink,
                                                     uniEncode: uniEncode, uniDecode: uniDecode, rgw: rgw};
