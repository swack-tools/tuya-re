# tuya-re

Control your Tuya devices locally: no cloud, no phone app, and (for the
direct paths) no gateway. tuya-re is a from-scratch implementation of Tuya's
local protocols: after a one-time credential pull, your commands never leave
your machine or your LAN.

The project merges three earlier proofs of concept into one tool. It drives
four device paths:

| Device family                        | Transport                                                  | Command group |
| ------------------------------------ | ---------------------------------------------------------- | ------------- |
| Fingerbots                           | Bluetooth LE (Tuya BLE v3)                                 | `ble`         |
| Wi-Fi switches and plugs             | LAN (Tuya local v3.3 and v3.4)                             | `switch`      |
| IR blasters (GWW-RC03 / JMIR05)      | Bluetooth LE (Tuya BLE v3)                                 | `ir`          |
| Fingerbots behind a Tuya BLE gateway | LAN, via [tinytuya](https://github.com/jasonacox/tinytuya) | `gateway`     |

The BLE and LAN stacks (framing, crypto, sessions) are hand-written on top of
`bleak` and `pycryptodome`. Only the gateway path delegates protocol work to
`tinytuya`.

## Prerequisites

- [uv](https://docs.astral.sh/uv/): all commands run through it.
- Python 3.11 or later (development and CI use 3.14; uv installs it for you).
- For BLE commands on macOS: run from Terminal or iTerm and approve the
  Bluetooth permission prompt on first use. A process launched without a GUI
  parent is stopped by the OS instead of prompted.

## Install

```bash
git clone https://github.com/swackhamer/tuya-re.git
cd tuya-re
uv sync
```

## Configure the project

1. Create `config.toml` if it is missing. `switch scan` and `switch sync` both
   write it for you, or copy the template by hand:

   ```bash
   cp config.example.toml config.toml
   ```

   Only `config.example.toml` is tracked; every `config.toml` variant, including
   `config.toml.bak`, is git-ignored.

2. Get your device credentials. The `local_key` is the only value not present
   on the wire, so it comes from the Tuya cloud once; everything else is
   recovered from the LAN.

   **Cloud (one time, free).** With an `access_token` from
   <https://iot.tuya.com> (API Explorer, or a QR login), `GET /v1.0/devices`
   lists the uuids and `GET /v1.0/devices/{id}` returns `local_key`, `uuid`,
   `category`, `model`, `node_id`, and `sub`. A `28841002` response means the
   IoT Core subscription lapsed: the token still works for these two calls.

   **LAN (no token needed).** `switch key <ip>` sends the JSON discovery packet
   to UDP 6668 and reads the plaintext `"7"` field of the TCP 6668 frames, which
   is the `local_key` on 3.3 bridges. `switch watch` listens passively on UDP
   6666/6667 and prints `id`, `ip`, and `version` for every device that
   broadcasts within `--timeout` seconds: handy right after a power-cycle.
   These 3.4 units answer on **6667 only**, and their broadcast carries
   `gwId`, `ip`, `version`, `productKey`, `active`, `ablilty`, `encrypt`,
   `token`, `wf_cfg` but **no** key.

   **Both at once.** `switch sync` merges them and writes `config.toml`:

   ```bash
   uv run switch sync --token <access_token>     # or set TUYA_ACCESS_TOKEN
   uv run switch sync                             # LAN-only, fills ip/version
   ```

   Existing values win, so `sync` never clobbers a good key; it only fills gaps
   and adds unseen devices.

3. Onboard a new plug with `switch scan`. It lists what the LAN sees, then asks
   one question per device:

   ```bash
   uv run switch --timeout 12 scan
   ```

   For each device it offers a name, preferring the existing block's label, then
   resolves reverse DNS for the address. When a name comes back, you can store
   it as `host`; otherwise the MAC from the ARP cache is shown and you can bind
   the numeric `ip`, or keep only the MAC as the identifier. The last prompt
   writes the block into `config.toml`.

   Every block written by `scan` or `sync` gets a `# created by tuya-re at
   <UTC> on host <hostname>` comment in the preceding line, and a new file gets the same line
   at the top.

4. Check `config.toml`. Configure only the sections you need: each maps to one
   command group. `config.toml` is git-ignored and is the only place real
   credentials belong. For what's secret and how to rotate keys, see
   [SECURITY.md](SECURITY.md).

Notes:

- The cloud response's `ip` is your public WAN address, not the device's LAN
  address. The LAN record's `ip` and `version` are what `switch` uses.
- The `local_key` rotates when a device is re-paired in the app. If control
  starts failing, re-run `switch sync` and it refreshes the gaps.
- `product_id` is the Tuya `pid` (for example `o7ve1lp3gfjvsvyo`), which is not
  the `productKey` seen in the UDP broadcast (`keyjup78v54myhan` on these
  plugs). Keep them straight when copying by hand.
- For the gateway path, the gateway's `local_key` and the Fingerbot's
  `node_id` come from `uv run python -m tinytuya wizard` (delete its output
  files after copying the values).

## Usage

Global flags (`-v`, `--device`, `--timeout`, `--config`) go before the
command. `--device` selects a named device, `all` for every configured device
of that type, or omit it for the configured default.

Every command group is available under the unified entry point,
`uv run tuya-re <group> <command>`. The standalone `fingerbot`, `switch`, and
`ir` scripts are shortcuts that skip the group prefix.

### Fingerbot over Bluetooth

```bash
uv run fingerbot scan                # find the device, print its address
uv run fingerbot status              # connect, pair, dump datapoints
uv run fingerbot click               # one press
uv run fingerbot press --duration 3  # press and hold about 3 seconds
uv run fingerbot --device all click --repeat 10   # both robots, in parallel
```

The tool scans for the Tuya BLE service, matches the uuid decrypted from the
advertisement, runs the handshake (`DEVICE_INFO`, derive the AES session key
from `srand`, then `PAIR`), and writes the click datapoint with a guaranteed
rising edge. `--repeat` and `--interval` fire multiple clicks over one
connection; the arm needs about 1.5 seconds per press-and-release cycle.

### Switch over the LAN

```bash
uv run switch status                 # discover, connect, report on or off
uv run switch on
uv run switch off
uv run switch toggle
uv run switch --device all off       # every switch, concurrently
uv run switch key 192.168.1.199      # id / uuid / model / version / ip / key
uv run switch --timeout 12 watch     # every device that broadcasts
uv run switch sync --token <token>   # discover and populate config.toml
uv run switch --timeout 12 scan      # ask per device, then write config.toml
```

`switch` finds the device by UDP broadcast (ports 6666/6667), then opens an
encrypted TCP session on port 6668 keyed by `local_key`. Protocol v3.3 uses
AES-ECB framed messages; v3.4 negotiates a session key first, then uses
HMAC-SHA256-framed messages. The relay is DP 1. v3.5 is detected but not
implemented.

The four discovery commands differ only in how much they read:

| Command | Needs token | Reads | Writes config.toml |
| --- | --- | --- | --- |
| `key <ip>` | no | UDP 6668 packet + TCP `"7"` field | no |
| `watch` | no | UDP 6666/6667 broadcasts | no |
| `sync` | optional | both, plus `GET /v1.0/devices` | yes |
| `scan` | no | broadcasts, reverse DNS, ARP | yes, per prompt |

`sync` is idempotent: it fills empty fields and appends new devices, and prints
how many blocks changed. Set `TUYA_ACCESS_TOKEN` in the environment to skip
`--token`.

`scan` is interactive. It names each device, tries reverse DNS, and falls back
to the ARP MAC, so a device keeps an identifier even when it later gets a new
address:

```text
name for eb9e1cdd21bfb6af87xvrk [smartplug_1]:
reverse dns: powerswitch1.lan
use this name as host [y]:
add to config.toml [y]:
```

Answering `n` to the host prompt offers to bind the numeric `ip` instead; `n`
in that prompt too keeps only the MAC. Press Enter to take each default, which is `y`.

### IR blaster over Bluetooth

```bash
uv run ir scan                       # find the blaster(s)
uv run ir status                     # connect, pair, dump datapoints
uv run ir learn                      # study mode: capture a code from a remote
uv run ir send "8iOQERoC"            # replay a captured code
```

`learn` puts the blaster in study mode; point the original remote at it and
press a button. The captured code prints as base64: Tuya's format of
little-endian 16-bit microsecond pulse durations: and `send` replays it.
DP defaults (send 201 as string, learn/study 202) are confirmed for the
JMIR05 module; override them with `--send-dp`, `--send-dp-type`,
`--learn-dp`, and `--study-dp` if your model differs. Unlike the global
flags, these four go after the `learn` or `send` command: for example,
`uv run ir send --send-dp 105 "8iOQERoC"`.

### Fingerbot through the Tuya gateway

```bash
uv run tuya-re gateway status        # dump sub-device status via the gateway
uv run tuya-re gateway click         # set click mode, then press
```

This path keeps Tuya's gateway in the loop: the Fingerbot is addressed as a
sub-device (`cid` = the wizard's `node_id`) of the gateway, and tinytuya
handles the LAN protocol. Status reads on BLE sub-devices often fail through
the gateway even though writes work (tinytuya issue #677): the click command
prints the status but doesn't stop on it. If the handshake fails, try
`version = "3.4"` first, then `"3.5"`, then `"3.3"`.

## How the parts fit

- `crypto`, `packet`, `protocol` for Tuya BLE v3, covering CRC16, MD5-derived
  login/session keys, AES-CBC frames, GATT chunking, and reassembly.
- `ble` for scanning, advertisement uuid decryption, and connected sessions.
- `devices` for per-product Fingerbot datapoint maps.
- `lan_protocol`, `lan_session`, `lan_discovery` for Tuya local v3.3/v3.4, with
  `0x000055AA` framing, session-key negotiation, UDP discovery.
- `key_recovery` for credential discovery, using UDP broadcasts, the TCP `"7"`
  field, the cloud `GET /v1.0/devices` pair, and the LAN/cloud merge.
- `ir` for the IR pulse codec and the learn/send flow.
- `gateway` for tinytuya sub-device addressing on the gateway path.
- `config`, `cli` for TOML credential loading and the argparse interface.

The protocol layers are transport-agnostic and unit-tested against fakes that
do real crypto, with framing pinned to byte-exact golden vectors from
`tinytuya` and `ha_tuya_ble`.

## Develop

Start with [HANDOFF.md](HANDOFF.md): it lists the verified device inventory, the
protocol facts, and the next tasks in priority order.

```bash
uv run pytest tests                  # run the test suite
uv run pytest tests --cov            # with coverage
uv run ruff check src tests          # lint
uv run ruff format --check src tests # formatting
vale README.md HANDOFF.md SECURITY.md # prose, Google style
```

`ble.py`, `lan_discovery.py`, and `cli.py` are hardware and entry-point
boundaries, exercised against real devices rather than unit tests; they're
excluded from coverage. The `.vale.ini` at the repo root selects the Google
style and disables the rules that fight Tuya's own field names.

## Continuous integration

Four GitHub Actions workflows run on every push and pull request to `main`:

- **Lint**: ruff lint and format checks on Python 3.14.
- **Codacy Coverage**: runs the tests with coverage and uploads the report
  to Codacy. Until the `CODACY_PROJECT_TOKEN` repository secret is set, the
  job still runs the tests and passes; it just skips the upload.
- **Codacy Security Scan**: static analysis; results appear under
  **Security** > **Code scanning**.
- **gitleaks**: scans the full git history for leaked secrets on every push.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `device ... not seen on UDP` (switch) | Make sure the plug is powered and on the same LAN, or set a static `ip` in `config.toml`. These 3.4 units broadcast on 6667, not 6666. |
| Switch set fails or decrypt error | The `local_key` is stale: re-run `uv run switch sync --token <token>`. |
| `switch watch` prints an empty `key=` | Expected on 3.4 units: the broadcast has no `"7"` field. Use `sync --token` for the key. |
| `28841002` from the cloud API | IoT Core subscription lapsed. The `access_token` still answers `GET /v1.0/devices`; only the API Explorer UI is blocked. |
| `Address already in use` binding 6666/6667 | A previous `watch` is still running; `SO_REUSEADDR` is set, so stop the old process and retry. |
| `device not found (N Tuya devices seen)` (BLE) | BLE advertising is intermittent; retry or raise `--timeout`. Power off the gateway and close the phone app: BLE allows one central. |
| BLE command stops immediately on macOS | Bluetooth permission: run from a real terminal and approve the prompt. |
| Gateway handshake fails or `Error 914` | Try `version = "3.4"`, then `"3.5"`, then `"3.3"`. |
| Gateway status shows an error but clicks work | Expected for BLE sub-devices (tinytuya issue #677): trust the write result. |

## Disclaimer

This is an independent project for controlling devices you own. It isn't
affiliated with or endorsed by Tuya.
