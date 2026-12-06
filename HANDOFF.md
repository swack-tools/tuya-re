# HANDOFF

State of `tuya-re` as of this session, and the next things worth doing.

## What this project is

Local-only control of Tuya devices: BLE Fingerbots, Wi-Fi switches/plugs, BLE IR
blasters, and Fingerbots behind a Tuya BLE gateway. Four command groups behind
one argparse front end, with shortcut scripts.

| Group | Transport | Shortcut script |
| --- | --- | --- |
| `ble` | Bluetooth LE, Tuya BLE v3 | `fingerbot` |
| `switch` | LAN, Tuya local v3.3 / v3.4 | `switch` |
| `ir` | Bluetooth LE, Tuya BLE v3 | `ir` |
| `gateway` | LAN via `tinytuya` |: (`tuya-re gateway …`) |

## Verified device inventory

Both Wi-Fi plugs are fully controllable over the LAN, no cloud in the loop.

| Name | ip | device_id | uuid | local_key | version |
| --- | --- | --- | --- | --- | --- |
| smartplug_1 | 192.168.1.199 | `eb9e1cdd21bfb6af87xvrk` | `c9d8aa08609cca00` | `vl'cxte!NNH<bKIg` | 3.4 |
| smartplug_2 | 192.168.1.200 | `eb2c2454c9ce0280e6xvcj` | `2050de9411bbd1ca` | `*k{A5PKDnfM(?&(v` | 3.4 |

Both are `product_id = o7ve1lp3gfjvsvyo`, model `BP20V4`, category `cz`.
Their UDP broadcast `productKey` is `keyjup78v54myhan`: a **different** field
from `product_id`; don't swap them.

Other devices on the account (BLE, not LAN): Bluetooth Gateway
`eb852f208152cc5600vfn3` / `50c54c04f54554ad`; Finger Robot
`ebf43b63c458ce525dqysw` and Finger Robot 2 `ebdc2b1544544c75deu1zj`, both
`@U6Xse1aW3L6a5oI`, `node_id` = their uuid; four GWW-RC03 blasters
(`xgahj3gjk3ftaejt`, model `JMIR05`).

Observed datapoints on a plug: `1` relay, `9` 0/1, `17`/`18`/`19`/`20` counters,
`22`–`25` power and energy, `38` `memory`, `39` overcharge, `40` `relay`
(light mode), `41` child lock, `42`–`44` timer strings.

## What was added this session

### `src/tuya_re/key_recovery.py` (new)

Stdlib-only, synchronous, no event loop.

- `_udp_discovery(ip)`: JSON-RPC discovery packet to UDP 6668.
- `iter_json_objects(raw)`: splits concatenated TCP JSON frames, nested-brace
  aware, skips malformed chunks.
- `read_local_key(ip)`: TCP 6668, returns the `"7"` field.
- `probe(ip, device_id)`: one device: `id`, `uuid`, `model`, `ip`, `version`,
  `key`; falls back to `uuid`, then to the supplied `device_id`.
- `watch(timeout)`: passive listener on UDP 6666 then 6667.
- `cloud_devices(token, endpoint)`: `GET /v1.0/devices` then
  `GET /v1.0/devices/{id}`; headers `a: t` and `t: <token>`.
- `merge_devices(watched, cloud)`: join by device id; cloud wins for identity
  fields, LAN supplies `ip` / `version`; blanks dropped; single-source records
  kept.

### `src/tuya_re/cli.py`

- `switch key [ip]`: print `id / uuid / model / version / ip / key`, exit `1`
  if no key.
- `switch watch`: one line per broadcasting device.
- `switch sync [--token T]`: cloud + LAN, merged, then written into
  `config.toml`. Reads `TUYA_ACCESS_TOKEN` if `--token` is omitted.
- `_write_switches` / `_dump_toml` / `_mini_toml`: fill-empty-fields-only merge,
  `tomli_w` when installed, stdlib writer otherwise.
- `_dispatch` now accepts sync handlers as well as coroutines.

### Tests

`tests/test_key_recovery.py`, 12 tests: frame splitting, nested / empty /
malformed JSON, key extraction, uuid fallback, sparse discovery, socket-error
tolerance, the exact UDP packet shape, merge precedence, single-source
retention, blank dropping, both cloud endpoints, `success: false` handling.

`tests/test_config.py`, 6 more tests for the writer: provenance shape, create
when missing, existing values win, per-block comments, `host` and `mac`, and
devices without an id.

**90 tests pass. `ruff check`, `ruff format --check`, and `vale` are clean.**

### `switch scan`

Interactive onboarding for a fresh plug. Per device it asks for a name, default
to the existing block's label; resolves reverse DNS and offers `host`; otherwise
shows the ARP MAC and offers to bind the numeric `ip`; keeps the MAC as the
identifier when neither is bound; then writes the block. Non-interactive runs
take every default, which is `y`.

The writer moved to `config.py` as `write_switches`, with `provenance_comment()`
for the `# created by tuya-re at <UTC> on host <hostname>` line. `_load` now
tolerates a missing file, and the credential makers use `dict.get` so partial
blocks load.

## Protocol facts learned (worth keeping)

1. These plugs broadcast on **UDP 6667 only**; 6666 stays silent. `watch` tries
   6666 with the full budget, then 6667 with a 1 s budget if 6666 was empty.
2. The broadcast payload is AES-ECB with the global key
   `md5(b"yGAdlopoPVldABfn")`, and starts with a **4-byte zero retcode** that
   must be stripped before decrypting, or ECB padding fails.
3. Broadcast fields: `gwId`, `ip`, `version`, `productKey`, `active`, `ablilty`,
   `encrypt`, `token`, `wf_cfg`. There is **no `"7"` field**, so on v3.4 the
   `local_key` is not recoverable from UDP.
4. v3.4 needs the nonce handshake (`SESS_KEY_NEG_START` / `RESP` / `FINISH`,
   then `derive_session_key_v34`). A plain CRC-framed v3.3 query gets `0 bytes`.
5. `AES-ECB` requires a **16-character** key. The 18-char "virtual id" is not a
   key. The 20-char `uuid` is not a key either.
6. `28841002` = IoT Core subscription lapsed. The `access_token` still answers
   `GET /v1.0/devices`; only the API Explorer UI is blocked.

## Reproduce the current state

```bash
uv sync
uv run pytest tests -q
uv run ruff check src tests && uv run ruff format --check src tests

uv run switch --device all --timeout 8 status
uv run switch --timeout 12 watch
uv run switch sync --token <access_token>
```

Note: `uv run pytest` without a path also collects the vendored tree under
`research/` and reports collection errors; use `uv run pytest tests -q`.

## Next work, in priority order

1. **New-plug onboarding flow.** Target: power a fresh Wi-Fi switch, join it to
   Wi-Fi in the app, then one command captures `device_id`, `uuid`, `ip`,
   `version`, `local_key` and writes `config.toml`. Today that needs two steps
   because the key only exists in the cloud record. Proposed: `switch add`
   that (a) reads the 6667 broadcast for `gwId` / `ip` / `version`, (b) calls
   `cloud_devices()` for the key, (c) merges, (d) writes, (e) verifies with a
   `DP_QUERY`. Print a numbered checklist and stop at the first failure.
2. **Cache the cloud response** next to `config.toml` (say
   `.tuya-devices.json`) so `switch sync` works offline on later runs, and
   report which fields came from cache vs live.
3. **Name → device map.** The cloud gives `name`; store it so
   `--device smartplug_1` and the app's label agree, and so `sync` can match a
   broadcast to an existing block by name instead of only by `device_id`.
4. **v3.5 support.** Detected in `lan_session._SUPPORTED_VERSIONS` but not
   implemented; the handshake differs.
5. **Coverage.** `key_recovery.py` is currently measured; `cli.py`, `ble.py`,
   and `lan_discovery.py` are omitted as hardware/entry-point boundaries. If
   `cli.py` gains more logic, split the pure helpers (merge, mini-TOML writer)
   into `key_recovery.py` so they get covered without a device.
6. **DP map for `o7ve1lp3gfjvsvyo`.** `devices.py` holds Fingerbot maps; the
   plug's datapoints preceding are only in this file. Add them so
   `switch status` can print names instead of bare ids.

## Known limits

- `watch` returns `key=` empty on v3.4 units: by protocol, not a bug.
- `sync` without a token is LAN-only, so `uuid` / `name` / `product_id` stay
  empty for new devices.
- The `access_token` expires; `switch sync` reports `token invalid` and falls
  back to the LAN result rather than failing hard.
- BLE needs a GUI parent on macOS (Terminal/iTerm) or the permission prompt
  never appears.
- After a power-cycle, `Host is down` / `No route to host` for a few seconds is
  normal: the ARP entry is stale. Re-run once the LED is solid.
