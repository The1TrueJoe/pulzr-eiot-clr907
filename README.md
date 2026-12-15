# pulzr-eiot-clr907

A [Pulzr](https://pulzr.net) gateway accessory type for the EIOT Club CLR907
USB LTE stick. Plugged into a PulzrOS gateway, it is part of that gateway, not
a device: offered on the gateway's **Backhaul** page by its USB id, attached
there, then adopted and set up from Pulzr, with nothing of it on the gateway.

The stick is a small router with its own web server at `192.168.1.1` out of
the box (the gateway reports where it is, if it was set to another LAN). Its
codec (`decoder.js`) runs in Pulzr and turns each command into the HTTP
requests the gateway makes for it (Pulzr docs, "Gateway accessories"). The
gateway reaches it one of two ways, which every command's `over` picks:

| `over` | Stick's USB mode | How |
|---|---|---|
| `usb` | router (CDC-ECM) | the stick is the gateway's USB uplink, and its router |
| `wifi` | MBIM | USB carries only the modem, so the gateway joins the stick's hidden Wi-Fi for the round, with the key Pulzr keeps for it, and leaves |

## Commands

Who may send each is who may change the gateway; `usb.mode` and
`stick.reboot` take the gateway's uplink away for a while, so they are a
person's, in the console.

| Command | What |
|---|---|
| `stick.adopt` | Puts the stick on a hidden network named `pz-<tag>` with a new key, then a new admin password, both made by Pulzr for the run. Each is kept in Pulzr (the Wi-Fi network store and the accessory's login) as soon as the stick takes it. Last, over USB, the gateway says whether the stick's LAN clashes with any network it can find (`ip.subnet.free`); if it does, the stick's LAN moves to the /24 the gateway names, the stick restarts its link, and the gateway's next lease tells Pulzr where it is. `password` if its admin password is not the factory one; `ssid` and `key` (its label's) to adopt one already in MBIM, over `wifi` |
| `usb.mode` | `mbim` or `router`. The stick restarts in the new mode |
| `wifi.rotate` | A new Wi-Fi key, kept in Pulzr |
| `status` | USB mode, whether it is connected, operator, APN, its cellular address, signal, SIM, firmware, whether its Wi-Fi radio is on: its `state`, shown on the gateway's Backhaul. Run when it is attached |
| `wifi.radio` | `on` true or false: its Wi-Fi radio off, or back on with the settings it had. A stick that is its gateway's USB uplink needs no hotspot. USB only, and refused in MBIM, where its Wi-Fi is the only way in; `usb.mode` will not go to MBIM while the radio is off |
| `stick.reboot` | Restarts it |
| `lan.check` | Asks the gateway whether the stick's LAN now clashes with a network it can find, and moves it if so, signing in only then. Pulzr asks it when one of the gateway's uplinks changes (`accessory.subnet`). USB only |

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

`tests.json` holds Pulzr's test vectors: status, and adoption with and without
a LAN clash, each with the stand-in's answers in the order the codec asks for
them. [pulzr-codec](https://github.com/pulzar-net/pulzr-codec) runs them in
the runtime Pulzr runs the codec in, here with `pulzr-codec test .` and on
every push in GitHub Actions; Pulzr deploys a push when its runs pass. After
changing the codec or the stand-in, `npm run vectors` records them again.

## License

MIT
