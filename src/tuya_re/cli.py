"""tuya_re CLI with four command groups: ble | switch | ir | gateway.

`ble` carries the BLE Fingerbot commands (scan | status | click | press);
`switch` carries LAN switch commands (on | off | toggle | status);
`ir` carries BLE IR-blaster commands (scan | status | probe | learn | send);
`gateway` clicks a Fingerbot through a Tuya BLE gateway via tinytuya.

Each command operates on one or more devices selected with --device:
a device name, omitted (the configured default), or "all".
"""

import argparse
import asyncio
import logging
import os
import socket
import subprocess
import sys
from collections.abc import Awaitable, Callable
from pathlib import Path

from bleak.exc import BleakError

from . import ble, gateway, key_recovery, lan_discovery, packet
from .config import (
    DEFAULT_PATH,
    Credentials,
    SwitchCredentials,
    load_fingerbots,
    load_gateway,
    load_ir_blasters,
    load_switches,
    provenance_comment,
    select_devices,
    write_switches,
)
from .const import DPType
from .devices import dp_map_for
from .ir import IRBlaster
from .lan_protocol import LanFrameError
from .lan_session import LanSwitch
from .protocol import Session

# errors from one device that shouldn't abort the others in an "all" run
_DEVICE_ERRORS = (TimeoutError, RuntimeError, BleakError, packet.FrameError)

# which config section feeds the BLE-session groups
_BLE_LOADERS = {"ble": load_fingerbots, "ir": load_ir_blasters}


async def cmd_scan(args) -> int:
    rc = 0
    for creds in _selected(args):
        try:
            device = await ble.find_device(creds, timeout=args.timeout)
            print(f"[{creds.name}] found: {device.address} ({device.name})")
        except _DEVICE_ERRORS as exc:
            print(f"[{creds.name}] error: {exc}", file=sys.stderr)
            rc = 1
    return rc


async def cmd_status(args) -> int:
    async def report(creds: Credentials, session: Session) -> None:
        await session.request_status()  # prompt the device to report DPs
        await asyncio.sleep(args.settle)
        if not session.dps:
            print(f"[{creds.name}] paired OK, but no datapoints reported")
        for dp_id, value in sorted(session.dps.items()):
            print(f"[{creds.name}] dp {dp_id:3d} = {value!r}")

    return await _for_each(args, report)


async def cmd_click(args) -> int:
    async def click(creds: Credentials, session: Session) -> None:
        dp_id = _trigger_dp(creds, args)
        for i in range(args.repeat):
            await _fire_trigger(creds, session, dp_id)
            print(f"[{creds.name}] click {i + 1}/{args.repeat} sent")
            if i + 1 < args.repeat:
                await asyncio.sleep(args.interval)

    return await _for_each(args, click)


async def cmd_press(args) -> int:
    async def press(creds: Credentials, session: Session) -> None:
        dps = dp_map_for(creds.product_id)
        print(f"[{creds.name}] setting hold time dp {dps.hold_time} = {args.duration}s")
        await session.set_dp(dps.hold_time, DPType.VALUE, args.duration)
        dp_id = _trigger_dp(creds, args)
        for i in range(args.repeat):
            await _fire_trigger(creds, session, dp_id)
            print(f"[{creds.name}] press {i + 1}/{args.repeat} sent")
            if i + 1 < args.repeat:
                await asyncio.sleep(args.interval)

    return await _for_each(args, press)


def _blaster(session: Session, args) -> IRBlaster:
    return IRBlaster(
        session,
        send_dp=args.send_dp,
        learn_dp=args.learn_dp,
        study_dp=args.study_dp,
        send_dp_type=DPType[args.send_dp_type],
    )


async def cmd_ir_learn(args) -> int:
    async def learn(creds: Credentials, session: Session) -> None:
        print(
            f"[{creds.name}] study mode — point the remote at the blaster "
            "and press a button..."
        )
        code = await _blaster(session, args).learn(timeout=args.timeout)
        print(f"[{creds.name}] learned: {code}")

    return await _for_each(args, learn)


async def cmd_ir_send(args) -> int:
    async def send(creds: Credentials, session: Session) -> None:
        await _blaster(session, args).send_ir(args.code)
        print(f"[{creds.name}] sent IR code ({len(args.code)} b64 chars)")

    return await _for_each(args, send)


def _selected(args) -> list[Credentials]:
    return select_devices(_BLE_LOADERS[args.group](args.config), args.device)


def _selected_switches(args) -> list[SwitchCredentials]:
    return select_devices(load_switches(args.config), args.device)


_SWITCH_ERRORS = (LanFrameError, TimeoutError, OSError)


async def _run_switch(creds, args, action) -> int:
    try:
        ip, version = creds.ip, creds.version
        if ip is None or version is None:
            disc_ip, disc_version = await lan_discovery.discover(
                creds.device_id, timeout=args.timeout
            )
            ip = ip or disc_ip
            version = version or disc_version
        switch = LanSwitch(creds.device_id, creds.local_key, version, ip)
        await action(creds, switch)
        return 0
    except _SWITCH_ERRORS as exc:
        print(f"[{creds.name}] error: {exc}", file=sys.stderr)
        return 1


async def _for_each_switch(args, action) -> int:
    results = await asyncio.gather(
        *(_run_switch(c, args, action) for c in _selected_switches(args))
    )
    return max(results, default=0)


async def cmd_switch_status(args) -> int:
    async def report(creds, switch):
        state = await switch.status()
        print(f"[{creds.name}] dp 1 = {'on' if state else 'off'}")

    return await _for_each_switch(args, report)


async def cmd_switch_on(args) -> int:
    async def act(creds, switch):
        await switch.turn_on()
        print(f"[{creds.name}] switch -> on")

    return await _for_each_switch(args, act)


async def cmd_switch_off(args) -> int:
    async def act(creds, switch):
        await switch.turn_off()
        print(f"[{creds.name}] switch -> off")

    return await _for_each_switch(args, act)


async def cmd_switch_toggle(args) -> int:
    async def act(creds, switch):
        await switch.toggle()
        state = await switch.status()
        print(f"[{creds.name}] switch -> {'on' if state else 'off'}")

    return await _for_each_switch(args, act)


def cmd_switch_key(args) -> int:
    """Recover device_id + local_key from the LAN and print them."""
    ip = args.ip or next((c.ip for c in _selected_switches(args) if c.ip), None)
    if not ip:
        print("no ip: pass one, or set ip in [switches.devices.*]", file=sys.stderr)
        return 1
    known = ""
    try:
        known = _selected_switches(args)[0].device_id
    except (ValueError, IndexError):
        pass
    device = key_recovery.probe(ip, known)
    for field in ("id", "uuid", "model", "version", "ip", "key"):
        print(f"{field:<8}= {device.get(field, '')}")
    if not device.get("key"):
        print("no local_key recovered (no `7` field in TCP frames)", file=sys.stderr)
        return 1
    return 0


def cmd_switch_watch(args) -> int:
    """Print every Tuya device that broadcasts on the LAN within --timeout."""
    devices = key_recovery.watch(timeout=args.timeout)
    if not devices:
        print("no Tuya devices broadcast in the window", file=sys.stderr)
        return 1
    for dev in devices:
        print("id={id} uuid={uuid} ip={ip} version={version} key={key}".format(**dev))
    return 0


def _write_switches(config_path, devices: list[dict]) -> int:
    """Merge `devices` into [switches] of config.toml; return how many changed."""
    return write_switches(config_path, devices, provenance_comment())


def cmd_switch_sync(args) -> int:
    """Fill config.toml from the cloud token, then the LAN broadcasts."""
    token = args.token or os.environ.get("TUYA_ACCESS_TOKEN") or ""
    devices: list[dict] = []
    if token:
        try:
            devices = key_recovery.cloud_devices(token)
        except Exception as exc:  # noqa: BLE001 - report and fall through
            print(f"cloud: {exc}", file=sys.stderr)
    lan = key_recovery.watch(timeout=args.timeout)
    merged = key_recovery.merge_devices(lan, devices)
    if not merged:
        print("nothing discovered", file=sys.stderr)
        return 1
    for dev in merged:
        print(
            "id={id} uuid={uuid} ip={ip} version={version} key={key}".format(
                **{k: dev.get(k, "") for k in ("id", "uuid", "ip", "version", "key")}
            )
        )
    changed = _write_switches(args.config, merged)
    print(f"updated {changed} device block(s) in {args.config}")
    return 0


def _ask(prompt: str, default: str = "y") -> str:
    """Read one answer, with a default for non-interactive runs."""
    try:
        answer = input(f"{prompt} [{default}]: ").strip()
    except EOFError:
        return default
    return answer or default


def _hostname_for(ip: str) -> str:
    """Reverse-DNS name for *ip*, or "" when the resolver has nothing."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except (OSError, socket.gaierror):
        return ""


def _mac_for(ip: str) -> str:
    """MAC for *ip* from the ARP cache, best effort."""
    try:
        out = subprocess.run(
            ["arp", "-n", ip], capture_output=True, text=True, check=False
        ).stdout
    except OSError:
        return ""
    for token in out.replace("(", "").replace(")", "").split():
        if ":" in token and len(token) == 17:
            return token.lower()
    return ""


def cmd_switch_scan(args) -> int:
    """Discover devices, then offer to write each one into config.toml."""
    found = key_recovery.watch(timeout=args.timeout)
    if not found:
        print("no Tuya devices broadcast in the window", file=sys.stderr)
        return 1
    known: dict = {}
    try:
        known = load_switches(args.config).devices
    except (FileNotFoundError, ValueError):
        pass
    for dev in found:
        named = next((n for n, c in known.items() if c.device_id == dev["id"]), "")
        dev["name"] = _ask(f"name for {dev['id']}", named or dev["id"][-6:])
        host = _hostname_for(dev.get("ip", ""))
        if host:
            print(f"reverse dns: {host}")
            if _ask("use this name as host", "y") == "y":
                dev["host"] = host
                dev["ip"] = ""
            else:
                mac = _mac_for(dev.get("ip", ""))
                if _ask(f"bind ip {dev['ip']} (mac {mac or 'unknown'})", "y") == "y":
                    dev["mac"] = mac
                else:
                    dev["ip"], dev["mac"] = "", mac
        else:
            mac = _mac_for(dev.get("ip", ""))
            print(f"no reverse dns; mac {mac or 'unknown'}")
            if _ask(f"bind ip {dev['ip']}", "y") == "y":
                dev["mac"] = mac
            else:
                dev["ip"], dev["mac"] = "", mac
        if _ask("add to config.toml", "y") == "y":
            _write_switches(args.config, [dev])
    return 0


def _gateway_targets(args):
    gw_cfg = load_gateway(args.config)
    if gw_cfg is None:
        raise ValueError("no [gateway] section configured in config.toml")
    return gw_cfg, select_devices(gw_cfg.fingerbots, args.device)


_GATEWAY_ERRORS = (gateway.GatewayError, TimeoutError, OSError)


async def cmd_gateway_click(args) -> int:
    gw_cfg, targets = _gateway_targets(args)
    if args.verbose:
        gateway.set_debug(True)
    gw = gateway.open_gateway(gw_cfg)
    rc = 0
    for fb in targets:
        try:
            dev = gateway.sub_device(gw, fb)
            # Status is informational only: BLE sub-devices often can't be
            # read through the gateway even though writes work (tinytuya
            # #677).
            print(f"[{fb.name}] status: {dev.status()}")
            gateway.click(dev)
            print(f"[{fb.name}] click sent — did it physically click?")
        except _GATEWAY_ERRORS as exc:
            print(f"[{fb.name}] error: {exc}", file=sys.stderr)
            rc = 1
    return rc


async def cmd_gateway_status(args) -> int:
    gw_cfg, targets = _gateway_targets(args)
    if args.verbose:
        gateway.set_debug(True)
    gw = gateway.open_gateway(gw_cfg)
    rc = 0
    for fb in targets:
        try:
            dev = gateway.sub_device(gw, fb)
            print(f"[{fb.name}] status: {dev.status()}")
        except _GATEWAY_ERRORS as exc:
            print(f"[{fb.name}] error: {exc}", file=sys.stderr)
            rc = 1
    return rc


def _trigger_dp(creds: Credentials, args) -> int:
    if args.dp is not None:
        return args.dp
    return dp_map_for(creds.product_id).click


async def _fire_trigger(creds: Credentials, session: Session, dp_id: int) -> None:
    """Actuate the arm with a guaranteed rising edge on the trigger DP.

    The Fingerbot presses only on a False->True transition; a falling edge
    does nothing. Driving the DP low first (when it isn't already low) makes
    the click work even if a previous run left the DP latched at True.
    """
    if session.dps.get(dp_id) is not False:
        await session.set_dp(dp_id, DPType.BOOL, False)
        await asyncio.sleep(0.3)
    print(f"[{creds.name}] sending dp {dp_id} = True")
    await session.set_dp(dp_id, DPType.BOOL, True)


async def _run_one(
    creds: Credentials,
    args,
    action: Callable[[Credentials, Session], Awaitable[None]],
) -> int:
    try:
        device = await ble.find_device(creds, timeout=args.timeout)
        client, session = await ble.connected_session(creds, device)
        try:
            await session.handshake()
            await action(creds, session)
        finally:
            await client.disconnect()
        return 0
    except _DEVICE_ERRORS as exc:
        print(f"[{creds.name}] error: {exc}", file=sys.stderr)
        return 1


async def _for_each(
    args,
    action: Callable[[Credentials, Session], Awaitable[None]],
) -> int:
    """Run action against every selected device concurrently.

    Each device gets its own BLE connection and Session, so `--device all`
    fires them simultaneously. Per-device errors are isolated and reflected
    in the exit code.
    """
    results = await asyncio.gather(
        *(_run_one(creds, args, action) for creds in _selected(args))
    )
    return max(results, default=0)


_HANDLERS = {
    ("ble", "scan"): cmd_scan,
    ("ble", "status"): cmd_status,
    ("ble", "click"): cmd_click,
    ("ble", "press"): cmd_press,
    ("switch", "on"): cmd_switch_on,
    ("switch", "off"): cmd_switch_off,
    ("switch", "toggle"): cmd_switch_toggle,
    ("switch", "status"): cmd_switch_status,
    ("switch", "key"): cmd_switch_key,
    ("switch", "watch"): cmd_switch_watch,
    ("switch", "sync"): cmd_switch_sync,
    ("switch", "scan"): cmd_switch_scan,
    ("ir", "scan"): cmd_scan,
    ("ir", "status"): cmd_status,
    ("ir", "probe"): cmd_status,
    ("ir", "learn"): cmd_ir_learn,
    ("ir", "send"): cmd_ir_send,
    ("gateway", "click"): cmd_gateway_click,
    ("gateway", "status"): cmd_gateway_status,
}


def _add_global_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--config", type=Path, default=DEFAULT_PATH, help="path to config.toml"
    )
    parser.add_argument(
        "--device",
        default=None,
        help="device name, or 'all' (default: configured default device)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=20.0,
        help="scan/discovery/learn timeout seconds",
    )
    parser.add_argument(
        "--settle",
        type=float,
        default=2.0,
        help="seconds to wait for DP status after pairing",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="verbose logging (hex-dump traffic and frames)",
    )


def _add_ble_commands(sub) -> None:
    sub.add_parser("scan", help="find the device, print address")
    sub.add_parser("status", help="connect, pair, dump reported datapoints")
    for name, helptext in [
        ("click", "trigger one or more clicks"),
        ("press", "click with a hold duration"),
    ]:
        p = sub.add_parser(name, help=helptext)
        p.add_argument(
            "--dp",
            type=int,
            default=None,
            help="override the trigger DP id (default per model)",
        )
        p.add_argument(
            "--repeat",
            type=int,
            default=1,
            help="number of clicks per device (one connection)",
        )
        p.add_argument(
            "--interval",
            type=float,
            default=1.5,
            help="seconds between repeated clicks (the arm needs "
            "~1.5s per full press/release cycle)",
        )
        if name == "press":
            p.add_argument(
                "--duration", type=int, required=True, help="hold time in seconds"
            )


def _add_switch_commands(sub) -> None:
    sub.add_parser("on", help="turn the switch on")
    sub.add_parser("off", help="turn the switch off")
    sub.add_parser("toggle", help="toggle the switch")
    sub.add_parser("status", help="report the switch state")
    key = sub.add_parser(
        "key", help="recover device_id + local_key from LAN frames (no cloud)"
    )
    key.add_argument("ip", nargs="?", default=None, help="device LAN ip to probe")
    sub.add_parser("watch", help="listen for device broadcasts and dump all their info")
    sync = sub.add_parser(
        "sync", help="fill config.toml from the cloud token and LAN broadcasts"
    )
    sync.add_argument("--token", default=None, help="Tuya cloud access_token")
    sub.add_parser("scan", help="discover devices and offer to add each to config.toml")


def _add_ir_dp_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--send-dp",
        type=int,
        default=201,
        dest="send_dp",
        help="ir_send DP id (201 confirmed for JMIR05)",
    )
    parser.add_argument(
        "--send-dp-type",
        default="STRING",
        dest="send_dp_type",
        choices=[t.name for t in DPType],
        help="DP type used for send",
    )
    parser.add_argument(
        "--learn-dp",
        type=int,
        default=202,
        dest="learn_dp",
        help="ir_study_code DP id (202 confirmed for JMIR05)",
    )
    parser.add_argument(
        "--study-dp",
        type=int,
        default=202,
        dest="study_dp",
        help="study-mode enter/exit DP id",
    )


def _add_ir_commands(sub) -> None:
    sub.add_parser("scan", help="find the device(s), print address")
    sub.add_parser("status", help="connect, pair, dump datapoints")
    sub.add_parser("probe", help="alias for status")
    learn = sub.add_parser("learn", help="enter study mode, capture an IR code")
    send = sub.add_parser("send", help="transmit a base64 IR code")
    send.add_argument("code", help="base64 Tuya IR code to send")
    for p in (learn, send):
        _add_ir_dp_flags(p)


def _add_gateway_commands(sub) -> None:
    sub.add_parser("click", help="click a Fingerbot through the Tuya gateway")
    sub.add_parser("status", help="dump sub-device status via the gateway")


def _dispatch(args) -> None:
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(name)s %(message)s",
    )
    handler = _HANDLERS[(args.group, args.command)]
    try:
        result = handler(args)
        if asyncio.iscoroutine(result):
            result = asyncio.run(result)
        sys.exit(result)
    except (FileNotFoundError, ValueError, NotImplementedError) as exc:
        # config-level errors (missing file, unknown --device) abort the run
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)


def main() -> None:
    """Unified entry point: `tuya-re <ble|switch|ir|gateway> <command>`."""
    parser = argparse.ArgumentParser(prog="tuya-re")
    _add_global_flags(parser)
    groups = parser.add_subparsers(dest="group", required=True)
    _add_ble_commands(
        groups.add_parser("ble", help="BLE Fingerbot commands").add_subparsers(
            dest="command", required=True
        )
    )
    _add_switch_commands(
        groups.add_parser("switch", help="LAN switch commands").add_subparsers(
            dest="command", required=True
        )
    )
    _add_ir_commands(
        groups.add_parser("ir", help="BLE IR-blaster commands").add_subparsers(
            dest="command", required=True
        )
    )
    _add_gateway_commands(
        groups.add_parser(
            "gateway", help="Fingerbot via Tuya gateway (tinytuya)"
        ).add_subparsers(dest="command", required=True)
    )
    _dispatch(parser.parse_args())


def switch_main() -> None:
    """Dedicated entry point so `switch on` works without the group prefix."""
    parser = argparse.ArgumentParser(prog="switch")
    _add_global_flags(parser)
    _add_switch_commands(parser.add_subparsers(dest="command", required=True))
    args = parser.parse_args()
    args.group = "switch"
    _dispatch(args)


def ble_main() -> None:
    """Dedicated entry point so `fingerbot click` works without the prefix."""
    parser = argparse.ArgumentParser(prog="fingerbot")
    _add_global_flags(parser)
    _add_ble_commands(parser.add_subparsers(dest="command", required=True))
    args = parser.parse_args()
    args.group = "ble"
    _dispatch(args)


def ir_main() -> None:
    """Dedicated entry point so `ir learn` works without the group prefix."""
    parser = argparse.ArgumentParser(prog="ir")
    _add_global_flags(parser)
    _add_ir_commands(parser.add_subparsers(dest="command", required=True))
    args = parser.parse_args()
    args.group = "ir"
    _dispatch(args)


if __name__ == "__main__":
    main()
