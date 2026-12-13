# pulzr-eiot-clr907

A [Pulzr](https://pulzr.net) device type for the EIOT Club CLR907 USB LTE stick:
plugged into a PulzrOS gateway, it is adopted and set up from Pulzr, with
nothing of it on the gateway.

The stick is a small router with its own web server at `192.168.11.1`. Its
codec (`decoder.js`) runs in Pulzr and turns each command into the HTTP
requests the gateway makes for it (Pulzr docs, "IP devices"). The gateway
reaches it one of two ways, which every command's `over` picks:

| `over` | Stick's USB mode | How |
|---|---|---|
| `usb` | router (CDC-ECM) | the stick is the gateway's USB uplink, and `192.168.11.1` its router |
| `wifi` | MBIM | USB carries only the modem, so the gateway joins the stick's hidden Wi-Fi for the round, with the key Pulzr keeps for it, and leaves |

## Commands

| Command | Who | What |
|---|---|---|
| `stick.adopt` | owner | Puts the stick on a hidden network named `pz-<tag>` with a new key, then a new admin password, both made by Pulzr for the run. Each is kept in Pulzr (the Wi-Fi network store and the device login) as soon as the stick takes it. `password` if its admin password is not the factory one; `ssid` and `key` (its label's) to adopt one already in MBIM, over `wifi` |
| `usb.mode` | owner | `mbim` or `router`. The stick restarts in the new mode |
| `wifi.rotate` | owner | A new Wi-Fi key, kept in Pulzr |
| `status` | operator | USB mode, whether it is connected, operator, APN, its cellular address, signal, SIM, firmware |
| `stick.reboot` | owner | Restarts it |

`pulzr.identify` matches the stick's login page (its Digest realm and server).

## The stick's API

`xml_action.cgi?method=get|set&module=duster&file=<name>`, an XML document
under `<RGW>` each way. Signing in is the stick's own Digest scheme, as its
web UI does it: `GET /login.cgi` for the challenge, `GET
/login.cgi?Action=Digest&...` with the response over `GET:/cgi/protected.cgi`,
then every request with `Authorization: Digest ...` whose `uri` is always
`/cgi/xml_action.cgi` and whose `nc` counts up from 1. An SSID is sent as four
hex digits a character.

The codec never touches the stick's IMEI or eSIM settings.

## Tests

```bash
npm ci
npm test
```

`test/stick.js` stands in for the stick's server, checking every Digest header
from the server's side. The commands were also run against a real stick on a
Raspberry Pi gateway.

## License

MIT
