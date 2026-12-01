# Antlin

**Tap the back of your iPhone → press Ctrl+V on your Linux laptop.**

Antlin sends screenshots and your iPhone clipboard to your laptop's Wayland clipboard
over your local Wi-Fi. No cloud, no cables, no app to open, no files to move.

```
 iPhone                                   Linux laptop (Wayland)
┌──────────────────────┐   HTTPS over    ┌────────────────────────────┐
│ Back Tap ×2          │   local Wi-Fi   │ antlin (systemd user svc)  │
│  → Take Screenshot   │ ──────────────▶ │  ✓ checks token            │
│ Back Tap ×3          │  POST /clip     │  ✓ PNG / JPEG / HEIC / text│
│  → Get Clipboard     │  Bearer token   │  → wl-copy  → Ctrl+V ✨    │
└──────────────────────┘                 └────────────────────────────┘
```

> [!NOTE]
> This is **not** Apple's Universal Clipboard. iOS doesn't let any third-party app
> watch the clipboard in the background, so Antlin syncs when you **tap**,
> not by itself. One gesture is as close as a non-Apple device can get.

---

## Contents

- [Requirements](#requirements)
- [Install on the laptop](#install-on-the-laptop)
- [iPhone setup](#iphone-setup) (one time, ~10 minutes)
- [Everyday use](#everyday-use)
- [Commands](#commands)
- [Security: what's protected and what isn't](#security)
- [Troubleshooting](#troubleshooting)
- [How it works (networking in 2 minutes)](#how-it-works)
- [Development](#development)

---

## Requirements

| | |
|---|---|
| **Laptop** | Linux with a **Wayland** desktop that supports the data-control protocol (niri, KDE Plasma, Sway, Hyprland, …), systemd, Avahi (mDNS), Python **3.11+**. Developed and tested on Fedora 44 + niri. |
| **iPhone** | Shortcuts app and **Back Tap** (iPhone 8 or later). Tested on iPhone 12 Pro Max, iOS 27. |
| **Network** | Both on the **same Wi-Fi**, and that Wi-Fi must let devices talk to each other. Home Wi-Fi and your iPhone's Personal Hotspot work. Campus, hotel and café Wi-Fi often don't (see [Troubleshooting](#troubleshooting)). |

The installer adds what's missing on Fedora: `wl-clipboard`, `qrencode`, `libheif-tools`,
`openssl`, `avahi-tools`, `libnotify`.

## Install on the laptop

```bash
git clone https://github.com/Thai-Anh-Nguyen/Antlin.git && cd Antlin
./install.sh
```

The installer will:

1. install missing packages (asks for your `sudo` password),
2. copy Antlin to `~/.local/lib/antlin` and add the `antlin` command to `~/.local/bin`,
3. open TCP port **47823** in firewalld,
4. run `antlin init`, which creates:
   - a random **token** (the shared secret both Shortcuts send),
   - a private **certificate authority (CA)**, protected by a **passphrase you choose**
     (you only need it again about every 2 years, for `antlin renew-cert`),
   - a **server certificate** for your laptop's network name, e.g. `my-laptop.local`.
5. start the background service.

Nothing secret is stored in the repository:

| File | What | Permissions |
|---|---|---|
| `~/.config/antlin/token` | bearer token | `0600` |
| `~/.config/antlin/config.toml` | optional settings (see below) | |
| `~/.local/share/antlin/ca/ca.key` | CA private key, **encrypted** | `0600` |
| `~/.local/share/antlin/ca/ca.crt` | CA certificate (public, goes on the iPhone) | |
| `~/.local/share/antlin/server.{key,crt}` | the laptop's TLS key + certificate | key `0600` |
| `~/Pictures/Antlin/` | copies of received images, deleted after 7 days | |

Uninstall with `./install.sh --uninstall`. It keeps your keys unless you delete those folders.

## iPhone setup

You do this once. Keep the laptop and iPhone on the same Wi-Fi.

### 1. Trust the laptop's certificate

This step lets your iPhone **prove** it's talking to *your* laptop and not to an impostor on the same Wi-Fi.

1. On the laptop run:
   ```bash
   antlin share-ca
   ```
   It shows a QR code, a URL and a **SHA-256 fingerprint**, and waits for 2 minutes.
2. Scan the QR code with the iPhone camera and open it in **Safari**. Tap **Allow** to download the profile.
3. Open **Settings**. Tap **Profile Downloaded** near the top, then **Install**.
4. **Check the fingerprint before you continue.** In the profile, tap **More Details** →
   the certificate → scroll to **Fingerprints → SHA-256**. It must match the terminal **exactly**.
   If it doesn't, someone tampered with the download. Delete the profile and stop.
5. **Settings → General → About → Certificate Trust Settings**. Turn on **Antlin CA (…)**.
   iOS warns you because this lets the CA vouch for websites. Antlin's CA is
   *name-constrained*: it can only ever vouch for your laptop's own `.local` name, nothing else.

### 2. Get the token

```bash
antlin token
```

Scan the QR code with the camera, tap the text and **Copy**. You'll paste it into both Shortcuts below.

### 3. Shortcut "Antlin Screenshot" (double tap)

In the **Shortcuts** app, tap **+** and add these actions in order:

1. **Take Screenshot**
2. **Save to Photo Album**, input *Screenshot*, album *Recents*. That way you keep it even if the laptop is unreachable.
3. **Copy to Clipboard**, input *Screenshot*. Now it's on the iPhone clipboard too.
4. **Get Contents of URL**
   - URL: `https://YOUR-LAPTOP.local:47823/clip` (`antlin status` prints the exact URL)
   - Tap **Show More**:
     - **Method:** `POST`
     - **Headers:** add one. Key `Authorization`, value `Bearer ` + your token
       (the word *Bearer*, a space, then the token)
     - **Request Body:** `File`, then pick the *Screenshot* variable
5. **Get Dictionary Value**: *Get **Value** for **result** in Contents of URL*
6. **Text**: tap inside it and pick the *Dictionary Value* variable.
   (Without this step, **If** only offers "has any value", because Shortcuts doesn't know the value is text.)
7. **If** *Text* **is not** `ok`
   - drag a **Show Notification** action *between* **If** and **Otherwise**, with the text
     `Antlin: laptop refused it`
   - "Otherwise" and "End If" are part of the If block. You can delete the empty Otherwise.

The finished shortcut reads:

```
Take screenshot
Save Screenshot to Recents
Copy Screenshot to clipboard
Get contents of https://YOUR-LAPTOP.local:47823/clip   (POST, Authorization header, File body)
Get Value for result in Contents of URL
Text: [Dictionary Value]
If [Text] is not ok
    Show notification "Antlin: laptop refused it"
End If
```

Tap ▶ to test. You'll get a screenshot of the Shortcuts editor itself, which is expected.

If the laptop can't be reached at all, Shortcuts stops at step 4 with its own error message,
so you'll know either way.

Name it **Antlin Screenshot**. In its settings (ⓘ), turn off *Show When Run* if offered.

### 4. Shortcut "Antlin Clipboard" (triple tap)

Easiest: in the Shortcuts list, touch and hold *Antlin Screenshot* → **Duplicate**, rename the copy to
**Antlin Clipboard**, then:

1. delete the first three actions (Take screenshot, Save, Copy),
2. add **Get Clipboard** at the very top,
3. in **Get Contents of URL**, set **Request Body → File → *Clipboard***.

Text and images both work. Copy some text, tap ▶, and the laptop shows "Text ready".

### 5. Assign them to Back Tap

**Settings → Accessibility → Touch → Back Tap**

- **Double Tap** → *Antlin Screenshot*
- **Triple Tap** → *Antlin Clipboard*

### 6. Try it

Double-tap the back of the phone. Within a second a notification appears on the laptop
(**Image ready — Ctrl+V**). Press Ctrl+V in any app.

## Everyday use

| You do (iPhone) | Laptop gets |
|---|---|
| Double-tap the back | a screenshot of what's on screen |
| Copy text in any app, then triple-tap | that text |
| Copy a photo, or *Copy and Delete* in the screenshot editor, then triple-tap | that image |

- Each item shows a notification. Text shows a preview, so **look before you paste into a terminal**.
- Trailing newlines are removed, so pasted text never "presses Enter" by itself.
- Images are also saved to `~/Pictures/Antlin/` for 7 days. Text is **never** written to disk.
- If the laptop is asleep or on another network, the Shortcut shows an error. Your
  screenshot is still in Photos.

## Commands

```text
antlin status        Is it running? Network name, IPs, firewall, certificate expiry
antlin pause         Stop listening (e.g. on public Wi-Fi). What you copied stays on the clipboard.
antlin resume        Start listening again
antlin token         Show the token as a QR code
antlin rotate-token  New token; update both Shortcuts afterwards
antlin renew-cert    New server certificate (asks for the CA passphrase). The iPhone needs no change.
antlin share-ca      Serve the CA certificate for 2 minutes (new phone, reset phone)
antlin init          Create anything that's missing (the installer runs this)
antlin serve         Run in the foreground (systemd does this for you)
```

Logs: `journalctl --user -u antlin -f`

### Settings (optional)

`~/.config/antlin/config.toml`:

```toml
# hostname = "my-laptop.local"   # default: this machine's hostname + ".local"
# port = 47823
# save_dir = "~/Pictures/Antlin"
# retention_days = 7
# max_bytes = 26214400            # 25 MB
# notify = true
# mdns = true                     # advertise _antlin._tcp
```

If you change `hostname` or `port`, run `antlin renew-cert` and update the Shortcut URLs.
If you change the hostname, you also need a new CA, because the CA is locked to one name:
delete `~/.local/share/antlin`, then run `antlin init` and `antlin share-ca` again.

## Security

What Antlin protects against, assuming you did the fingerprint check:

| Threat | Protected? | How |
|---|---|---|
| Someone on the Wi-Fi **reads** your screenshots or token | ✅ | HTTPS (TLS 1.2+) |
| A fake device **pretends to be your laptop** | ✅ | iPhone only trusts a certificate from *your* CA, and refuses before sending anything |
| A stranger **pushes** junk onto your clipboard | ✅ | 32-byte bearer token, checked before the body is read |
| Someone **guesses** tokens | ✅ | 10 wrong tokens in a minute → that device is ignored for 5 min, and you get a notification |
| Huge uploads fill memory or disk | ✅ | 25 MB limit, rejected from the header alone; saved images expire after 7 days |
| Your stolen **CA key** used against other websites | ✅ | CA is name-constrained to your laptop's name; key is passphrase-encrypted |
| Others on the Wi-Fi **see that you run Antlin** | ❌ | mDNS announces your laptop's name and the service. Use `antlin pause` if you mind |
| Someone with your **unlocked phone** | ❌ | They can run the Shortcuts. Rotate the token if your phone was compromised |

**On public Wi-Fi** (café, airport): it's encrypted and authenticated, so it's safe to use.
For privacy, consider `antlin pause`, or connect the laptop to your **iPhone's Personal Hotspot**.
That network is just your two devices.

## Troubleshooting

Start with `antlin status`. It checks most of the things below.

**The Shortcut says it couldn't connect / the server can't be found**
- Are both devices on the **same** Wi-Fi? (Mobile data doesn't count.)
- Is the laptop awake and the service running? `antlin status`
- Many campus/hotel/café networks have **client isolation**, which blocks devices from reaching
  each other, or they block **mDNS**, so the `.local` name doesn't resolve. Use your iPhone's
  **Personal Hotspot** instead.
- VPNs on the laptop must exclude local networks (`10.0.0.0/8`, `172.16.0.0/12`,
  `192.168.0.0/16`, `224.0.0.0/24`). Cloudflare WARP does by default.

**"The request timed out" (sometimes works, sometimes not)**

Avahi announces your laptop's name with the addresses of *every* network interface, including
VPNs (Cloudflare WARP, WireGuard, Tailscale), Docker bridges and VM networks. The iPhone picks one of them at
random, and those addresses aren't reachable from the Wi-Fi. `antlin status` warns about this
(`mDNS addrs PROBLEM`). To fix it, let Avahi use only your real network interfaces
(find their names with `ip -br link`; Wi-Fi usually starts with `wl`, Ethernet with `en`).
Replace `WIFI,ETHERNET` below with yours, e.g. `wlp2s0,enp3s0`:

```bash
sudo sed -i 's/^#\?allow-interfaces=.*/allow-interfaces=WIFI,ETHERNET/' /etc/avahi/avahi-daemon.conf
sudo systemctl restart avahi-daemon
antlin status   # the "mDNS addrs PROBLEM" line should be gone
```

Antlin listens on both IPv4 and IPv6, because iPhones often connect over IPv6 link-local
addresses (`fe80::…`) when they find them via mDNS.

**"There is a problem with the certificate" / SSL error on the iPhone**
- Did you turn on full trust? *Settings → General → About → Certificate Trust Settings*.
- `antlin status` shows **mDNS name PROBLEM**: another device on the network has your laptop's name,
  so Avahi renamed yours (e.g. `my-laptop-2.local`). The certificate only matches the original name.
  Rename the other device, or restart Avahi once it has left.
- Certificate expired? `antlin status` shows the date. Run `antlin renew-cert`.

**401 / "laptop refused it"**: run `journalctl --user -u antlin -n 20`. The log says why (it never prints the token):

| Log says | Fix in *Get Contents of URL* → Headers |
|---|---|
| `no Authorization header` | The header row is missing or incomplete, or the key is misspelled (`Authorization`, with a **z**) |
| `must start with 'Bearer '` | The value must be `Bearer`, one space, then the token |
| `token mismatch (got N chars, expected 43)` | Wrong or partial token. Recopy it from `antlin token` |

Also check that **Method** is `POST`. A `GET /clip … 404` in the log means it's still on GET.

**429**: too many wrong tokens recently. Wait 5 minutes and fix the token.

**Notification appears but Ctrl+V pastes nothing**: your compositor may not support the
`wlr-data-control` / `ext-data-control` protocol. Check with `wl-paste --list-types`.

## How it works

The networking ideas Antlin relies on:

- **IP address & LAN.** Every device on your Wi-Fi gets an address (e.g. `192.168.1.23`) from the
  router via **DHCP**. Addresses change between networks and over time, so Antlin uses a name instead.
- **mDNS (`.local` names).** With no DNS server that knows your laptop's name, the iPhone shouts to the
  whole Wi-Fi: *"who is `my-laptop.local`?"* Your laptop's **Avahi** daemon answers with its current IP.
  It works on any network that passes multicast, with no setup.
- **Port.** One machine can run many network programs; a port number (47823) picks which one.
  The **firewall** decides which ports strangers may connect to.
- **HTTP.** The iPhone sends a `POST /clip` request: headers say who it is (`Authorization`) and what
  it carries; the body is the image or text. The laptop answers with a status code: `200` OK,
  `401` bad token, `413` too big, `415` unsupported type, `429` slow down.
- **TLS (the S in HTTPS).** Encrypts the connection and proves the laptop's identity with a
  certificate. Normally a public CA vouches for a website. Here **your own CA** vouches for your laptop,
  and your iPhone trusts it because you installed it and checked its fingerprint.
- **The Wayland clipboard isn't storage.** A program *offers* data, and the app you paste into
  asks that program for it. `wl-copy` stays running in the background, holding your item until the next copy.
  A background service may only do this through the compositor's *data-control* protocol.

## Development

```bash
python3 -m unittest -v      # 24 tests; real HTTPS with a throwaway CA and a fake wl-copy
python3 -m antlin --help    # run from the checkout without installing
```

Layout:

```
antlin/
  config.py   paths & settings (secrets live outside the repo)
  certs.py    private CA + server certificate via the openssl CLI
  server.py   HTTPS receiver, auth, rate limiting, mDNS advertisement
  media.py    type detection, HEIC→PNG, wl-copy, saving, notifications
  cli.py      the `antlin` command
systemd/antlin.service
install.sh
tests/
```

No third-party Python packages, only the standard library.

Ideas for later: laptop → iPhone, clipboard history, a pre-built Shortcut file.

## License

[MIT](LICENSE)
