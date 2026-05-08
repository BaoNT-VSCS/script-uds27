#!/usr/bin/env python3
"""
seed_key_exchange

Minimal UDS 0x27 Seed/Key exchange tester for the reversed SeedKey(BMS).dll case.

Run:
    python3 seed_key_exchange.py -c can0 -t 693 -r 613

Then input:
    Input session flow: 03
    Input RequestSeed sub-function: 01

Hard-coded reverse result in code:
    key16 = HMAC-SHA1(secret_by_case, seed16)[:16]

The script intentionally does NOT print the hard-coded secret values in normal logs.
Use only on an ECU, simulator, or bench that you are authorized to test.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import math
import re
import sys
import time
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Tuple


VERSION = "2.1.0-minimal-log"


NRC_NAMES: Dict[int, str] = {
    0x10: "generalReject",
    0x11: "serviceNotSupported",
    0x12: "subFunctionNotSupported",
    0x13: "incorrectMessageLengthOrInvalidFormat",
    0x21: "busyRepeatRequest",
    0x22: "conditionsNotCorrect",
    0x24: "requestSequenceError",
    0x31: "requestOutOfRange",
    0x33: "securityAccessDenied",
    0x35: "invalidKey",
    0x36: "exceededNumberOfAttempts",
    0x37: "requiredTimeDelayNotExpired",
    0x78: "responsePending",
    0x7E: "subFunctionNotSupportedInActiveSession",
    0x7F: "serviceNotSupportedInActiveSession",
}


@dataclass(frozen=True)
class SecretCase:
    """One SecurityAccess branch recovered from GenerateKeyEx.

    Reverse evidence:
        switch(param_3): case 1 / 3 / 5 / 7
        local_10 = 0x1022BA0A
        local_c changes per case
        secret = little32(local_10) || little32(local_c)

    Normal runtime logs deliberately hide secret values.
    """

    case_id: int
    request_seed_subfn: int
    send_key_subfn: int
    local_10: int
    local_c: int
    secret: bytes


def le32(value: int) -> bytes:
    return int(value & 0xFFFFFFFF).to_bytes(4, byteorder="little", signed=False)


LOCAL_10 = 0x1022BA0A

SECRET_CASES_BY_SEED_SUBFN: Dict[int, SecretCase] = {
    0x01: SecretCase(
        case_id=1,
        request_seed_subfn=0x01,
        send_key_subfn=0x02,
        local_10=LOCAL_10,
        local_c=0xC7B43869,
        secret=le32(LOCAL_10) + le32(0xC7B43869),
    ),
    0x03: SecretCase(
        case_id=3,
        request_seed_subfn=0x03,
        send_key_subfn=0x04,
        local_10=LOCAL_10,
        local_c=0x9EE42D59,
        secret=le32(LOCAL_10) + le32(0x9EE42D59),
    ),
    0x05: SecretCase(
        case_id=5,
        request_seed_subfn=0x05,
        send_key_subfn=0x06,
        local_10=LOCAL_10,
        local_c=0x348D8274,
        secret=le32(LOCAL_10) + le32(0x348D8274),
    ),
    0x07: SecretCase(
        case_id=7,
        request_seed_subfn=0x07,
        send_key_subfn=0x08,
        local_10=LOCAL_10,
        local_c=0xB8C3A09D,
        secret=le32(LOCAL_10) + le32(0xB8C3A09D),
    ),
}


class UdsError(Exception):
    pass


class Log:
    def __init__(self, *, verbose: bool = False, show_tx_can: bool = True) -> None:
        self.verbose = verbose
        self.show_tx_can = show_tx_can

    def info(self, message: str) -> None:
        print(message, flush=True)

    def sent(self, can_id: int, data: bytes) -> None:
        if self.show_tx_can:
            print(f"Sent: {can_id:X}#{data.hex().upper()}", flush=True)

    def recv_raw(self, can_id: int, data: bytes) -> None:
        if self.verbose:
            print(f"Recv: {can_id:X}#{data.hex().upper()}", flush=True)

    def debug(self, message: str) -> None:
        if self.verbose:
            print(message, flush=True)


def import_python_can() -> Any:
    try:
        import can  # type: ignore
    except ImportError as exc:
        print("Missing dependency: python-can. Install with: pip install python-can", file=sys.stderr)
        raise SystemExit(2) from exc
    return can


def parse_hex_int(value: str) -> int:
    text = str(value).strip().replace("_", "")
    if not text:
        raise argparse.ArgumentTypeError("empty hex value")
    try:
        return int(text, 16)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid hex value: {value}") from exc


def parse_byte(value: str) -> int:
    n = parse_hex_int(value)
    if not 0 <= n <= 0xFF:
        raise argparse.ArgumentTypeError(f"byte out of range 00..FF: {value}")
    return n


def parse_can_id(value: str) -> int:
    n = parse_hex_int(value)
    if not 0 <= n <= 0x1FFFFFFF:
        raise argparse.ArgumentTypeError(f"CAN ID out of range: {value}")
    return n


def parse_session_flow(text: str) -> List[int]:
    normalized = str(text or "").strip()
    if not normalized:
        raise ValueError("session flow cannot be empty")
    tokens = [t for t in re.split(r"[\s,;>\-]+", normalized) if t]
    flow = [parse_byte(t) for t in tokens]
    if not flow:
        raise ValueError("session flow cannot be empty")
    return flow


def bhex(data: bytes) -> str:
    return data.hex().upper()


def spaced(data: bytes) -> str:
    return " ".join(f"{b:02X}" for b in data)


def hx(value: int, width: int = 2) -> str:
    return f"0x{value:0{width}X}"


def pad8(data: Iterable[int], pad: int) -> bytes:
    out = bytes(data)
    if len(out) > 8:
        raise ValueError("CAN payload is longer than 8 bytes")
    return out + bytes([pad & 0xFF] * (8 - len(out)))


@dataclass
class UdsResult:
    positive: bool
    response: bytes = b""
    nrc: Optional[int] = None
    note: str = ""

    def short(self) -> str:
        if self.positive:
            return "positive"
        if self.nrc is not None:
            return f"NRC {hx(self.nrc)} - {NRC_NAMES.get(self.nrc, 'unknownNRC')}"
        return self.note or "error"


class IsoTp:
    """Minimal normal-addressing ISO-TP transport over python-can."""

    def __init__(
        self,
        bus: Any,
        can_module: Any,
        txid: int,
        rxid: int,
        log: Log,
        *,
        extended_id: bool = False,
        pad: int = 0x00,
        fc_bs: int = 0x00,
        fc_stmin: int = 0x00,
        request_stmin: float = 0.0,
    ) -> None:
        self.bus = bus
        self.can = can_module
        self.txid = txid
        self.rxid = rxid
        self.log = log
        self.extended_id = extended_id
        self.pad = pad & 0xFF
        self.fc_bs = fc_bs & 0xFF
        self.fc_stmin = fc_stmin & 0xFF
        self.request_stmin = max(0.0, request_stmin)

    def send_can(self, data: bytes) -> None:
        msg = self.can.Message(
            arbitration_id=self.txid,
            data=data,
            is_extended_id=self.extended_id,
        )
        self.bus.send(msg)
        self.log.sent(self.txid, data)

    def recv_can(self, timeout: float) -> Optional[bytes]:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            remaining = max(0.0, deadline - time.monotonic())
            msg = self.bus.recv(timeout=remaining)
            if msg is None:
                return None
            data = bytes(msg.data)
            if msg.arbitration_id == self.rxid:
                self.log.recv_raw(msg.arbitration_id, data)
                return data
            self.log.debug(f"Skip: {msg.arbitration_id:X}#{data.hex().upper()}")
        return None

    @staticmethod
    def stmin_to_seconds(stmin: int) -> float:
        if 0x00 <= stmin <= 0x7F:
            return stmin / 1000.0
        if 0xF1 <= stmin <= 0xF9:
            return (stmin - 0xF0) / 10000.0
        return 0.0

    def send_payload(self, payload: bytes) -> None:
        if len(payload) <= 7:
            self.send_can(pad8([len(payload)] + list(payload), self.pad))
            return

        total_len = len(payload)
        self.send_can(pad8([0x10 | ((total_len >> 8) & 0x0F), total_len & 0xFF] + list(payload[:6]), self.pad))

        fc = self.recv_can(timeout=1.0)
        if fc is None:
            raise TimeoutError("timeout waiting for FlowControl after FirstFrame")
        if len(fc) < 3 or (fc[0] >> 4) != 0x3:
            raise UdsError(f"expected FlowControl, got {bhex(fc)}")
        if (fc[0] & 0x0F) != 0x00:
            raise UdsError(f"FlowControl status is not ContinueToSend: {bhex(fc)}")

        block_size = fc[1]
        stmin_s = max(self.request_stmin, self.stmin_to_seconds(fc[2]))
        offset = 6
        seq = 1
        sent_in_block = 0

        while offset < total_len:
            if stmin_s > 0:
                time.sleep(stmin_s)
            chunk = payload[offset:offset + 7]
            self.send_can(pad8([0x20 | (seq & 0x0F)] + list(chunk), self.pad))
            offset += len(chunk)
            seq = (seq + 1) & 0x0F
            sent_in_block += 1

            if block_size and sent_in_block >= block_size and offset < total_len:
                fc = self.recv_can(timeout=1.0)
                if fc is None:
                    raise TimeoutError("timeout waiting for next FlowControl")
                if len(fc) < 3 or (fc[0] >> 4) != 0x3 or (fc[0] & 0x0F) != 0x00:
                    raise UdsError(f"bad FlowControl: {bhex(fc)}")
                block_size = fc[1]
                stmin_s = max(self.request_stmin, self.stmin_to_seconds(fc[2]))
                sent_in_block = 0

    def send_flow_control(self) -> None:
        self.send_can(pad8([0x30, self.fc_bs, self.fc_stmin], self.pad))

    def recv_payload(self, timeout: float, *, frame_label: str = "Response") -> bytes:
        data = self.recv_can(timeout=timeout)
        if data is None:
            raise TimeoutError("timeout waiting for ISO-TP response")
        if len(data) == 0:
            raise UdsError("empty CAN frame")

        pci_type = data[0] >> 4

        if pci_type == 0x0:
            length = data[0] & 0x0F
            return data[1:1 + length]

        if pci_type == 0x1:
            total_len = ((data[0] & 0x0F) << 8) | data[1]
            payload = bytearray(data[2:8])
            remaining = max(0, total_len - len(payload))
            total_cf = math.ceil(remaining / 7) if remaining else 0
            self.log.info(f"{frame_label} frame received")
            self.send_flow_control()

            expected_seq = 1
            got_cf = 0
            while len(payload) < total_len:
                cf = self.recv_can(timeout=timeout)
                if cf is None:
                    raise TimeoutError("timeout waiting for ConsecutiveFrame")
                if not cf or (cf[0] >> 4) != 0x2:
                    continue
                seq = cf[0] & 0x0F
                if seq != expected_seq:
                    raise UdsError(f"wrong ConsecutiveFrame SN: expected {expected_seq:X}, got {seq:X}")
                payload.extend(cf[1:8])
                got_cf += 1
                if total_cf:
                    self.log.info(f"Received chunk {got_cf}/{total_cf}")
                expected_seq = (expected_seq + 1) & 0x0F

            return bytes(payload[:total_len])

        if pci_type == 0x3:
            raise UdsError(f"unexpected FlowControl from ECU: {bhex(data)}")

        raise UdsError(f"unknown ISO-TP PCI type: {pci_type:X} in {bhex(data)}")

    def uds_request(
        self,
        payload: bytes,
        *,
        timeout: float,
        response_pending_timeout: float,
        frame_label: str = "Response",
        wait_message: Optional[str] = None,
    ) -> bytes:
        self.send_payload(payload)
        if wait_message:
            self.log.info(wait_message)

        deadline = time.monotonic() + response_pending_timeout
        while True:
            remaining = max(0.0, min(timeout, deadline - time.monotonic()))
            if remaining <= 0:
                raise TimeoutError("timeout waiting for final UDS response")
            response = self.recv_payload(timeout=remaining, frame_label=frame_label)
            self.log.debug(f"RX UDS: {spaced(response)}")

            if len(response) >= 3 and response[0] == 0x7F and response[1] == payload[0] and response[2] == 0x78:
                self.log.info("Response pending; waiting for final response...")
                continue

            return response


def parse_uds_response(response: bytes, service_id: int, subfn: int) -> UdsResult:
    if not response:
        return UdsResult(False, response=response, note="empty response")

    if response[0] == 0x7F:
        nrc = response[2] if len(response) >= 3 else None
        return UdsResult(False, response=response, nrc=nrc, note="negative response")

    expected_sid = (service_id + 0x40) & 0xFF
    if response[0] != expected_sid:
        return UdsResult(False, response=response, note=f"unexpected SID {hx(response[0])}, expected {hx(expected_sid)}")

    if len(response) >= 2 and response[1] != subfn:
        return UdsResult(False, response=response, note=f"sub-function mismatch {hx(response[1])}, expected {hx(subfn)}")

    return UdsResult(True, response=response, note="positive response")


def uds_call(
    isotp: IsoTp,
    service_id: int,
    subfn: int,
    extra: bytes,
    args: argparse.Namespace,
    log: Log,
    *,
    frame_label: str = "Response",
    wait_message: Optional[str] = None,
) -> UdsResult:
    payload = bytes([service_id, subfn]) + extra
    try:
        response = isotp.uds_request(
            payload,
            timeout=args.timeout,
            response_pending_timeout=args.response_pending_timeout,
            frame_label=frame_label,
            wait_message=wait_message,
        )
        return parse_uds_response(response, service_id, subfn)
    except Exception as exc:
        log.info(f"Error: {type(exc).__name__}: {exc}")
        return UdsResult(False, note=f"{type(exc).__name__}: {exc}")


def open_session_flow(isotp: IsoTp, session_flow: List[int], args: argparse.Namespace, log: Log) -> bool:
    for session_subfn in session_flow:
        log.info(f"Requesting session 0x{session_subfn:02X}...")
        result = uds_call(isotp, 0x10, session_subfn, b"", args, log, frame_label="Session")

        if result.positive:
            log.info(f"Session 0x{session_subfn:02X} confirmed!")
            if args.post_session_delay > 0:
                log.info(f"Waiting {args.post_session_delay:.2f}s after session change...")
                time.sleep(args.post_session_delay)
            continue

        if result.nrc in {0x7E, 0x7F} and not args.strict_session:
            log.info(f"Session 0x{session_subfn:02X}: {result.short()}; continuing")
            if args.post_session_delay > 0:
                time.sleep(args.post_session_delay)
            continue

        log.info(f"Session 0x{session_subfn:02X} failed: {result.short()}")
        return False

    return True


def request_seed(isotp: IsoTp, seed_subfn: int, args: argparse.Namespace, log: Log) -> Tuple[Optional[bytes], UdsResult]:
    for attempt in range(1, args.nrc37_retries + 2):
        log.info(f"Requesting seed with sub-function 0x{seed_subfn:02X}...")
        result = uds_call(
            isotp,
            0x27,
            seed_subfn,
            b"",
            args,
            log,
            frame_label="Seed",
            wait_message="Waiting for seed...",
        )

        if result.positive:
            seed = result.response[2:]
            log.info(f"Seed: {bhex(seed)}")
            return seed, result

        if result.nrc == 0x37 and attempt <= args.nrc37_retries:
            wait_s = args.nrc37_wait * attempt
            log.info(f"RequestSeed returned {result.short()}; waiting {wait_s:.2f}s then retrying...")
            time.sleep(wait_s)
            continue

        log.info(f"RequestSeed failed: {result.short()}")
        return None, result

    return None, UdsResult(False, note="unreachable")


def compute_key(seed: bytes, case: SecretCase, log: Log) -> bytes:
    digest20 = hmac.new(case.secret, seed, hashlib.sha1).digest()
    key16 = digest20[:16]
    log.info(f"Key: {bhex(key16)}")
    if log.verbose:
        log.info(f"Digest20: {bhex(digest20)}")
    return key16


def send_key(isotp: IsoTp, key_subfn: int, key: bytes, args: argparse.Namespace, log: Log) -> UdsResult:
    if args.key_delay > 0:
        log.info(f"Waiting {args.key_delay:.2f}s before sending key...")
        time.sleep(args.key_delay)

    for attempt in range(1, args.nrc37_retries + 2):
        log.info(f"Sending key with sub-function 0x{key_subfn:02X}: {bhex(key)}")
        result = uds_call(isotp, 0x27, key_subfn, key, args, log, frame_label="SendKey")

        if result.positive:
            log.info(f"Unlock success: {spaced(result.response)}")
            return result

        if result.nrc == 0x37 and attempt <= args.nrc37_retries:
            wait_s = args.nrc37_wait * attempt
            log.info(f"SendKey returned {result.short()}; waiting {wait_s:.2f}s then retrying...")
            time.sleep(wait_s)
            continue

        log.info(f"SendKey failed: {result.short()}")
        return result

    return UdsResult(False, note="unreachable")


def run_exchange(isotp: IsoTp, session_flow: List[int], seed_subfn: int, args: argparse.Namespace, log: Log) -> int:
    case = SECRET_CASES_BY_SEED_SUBFN.get(seed_subfn)
    if case is None:
        supported = ", ".join(f"{x:02X}" for x in sorted(SECRET_CASES_BY_SEED_SUBFN))
        log.info(f"Unsupported RequestSeed sub-function: 0x{seed_subfn:02X}")
        log.info(f"Supported RequestSeed sub-functions: {supported}")
        return 2

    log.info(
        f"Running flow: Session -> RQ Seed(0x{case.request_seed_subfn:02X}) "
        f"-> Calc Key -> Send Key(0x{case.send_key_subfn:02X})"
    )

    if not open_session_flow(isotp, session_flow, args, log):
        return 1

    seed, seed_result = request_seed(isotp, seed_subfn, args, log)
    if seed is None or not seed_result.positive:
        return 1

    if len(seed) != 16:
        log.info(f"Warning: expected 16-byte seed, got {len(seed)} byte(s).")

    if len(seed) > 0 and all(b == 0x00 for b in seed):
        log.info("Zero seed returned; ECU may already consider this level unlocked.")
        log.info("No key sent.")
        return 0

    key = compute_key(seed, case, log)

    if args.seed_only:
        log.info("Seed-only mode: key calculated, SendKey not transmitted.")
        return 0

    result = send_key(isotp, case.send_key_subfn, key, args, log)
    return 0 if result.positive else 1


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="seed_key_exchange",
        description="Minimal hard-coded UDS 0x27 HMAC-SHA1 seed/key tester.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")

    parser.add_argument("-c", "--channel", default="can0", help="CAN channel, e.g. can0")
    parser.add_argument("-t", "--txid", required=True, type=parse_can_id, help="tester TX CAN ID, hex; example: 693")
    parser.add_argument("-r", "--rxid", required=True, type=parse_can_id, help="ECU RX CAN ID, hex; example: 613")
    parser.add_argument("--interface", default="socketcan", help="python-can interface")
    parser.add_argument("--extended-id", action="store_true", help="use 29-bit CAN identifiers")

    parser.add_argument("--timeout", type=float, default=1.0, help="per-frame response timeout in seconds")
    parser.add_argument("--response-pending-timeout", type=float, default=5.0, help="max wait after NRC 0x78")
    parser.add_argument("--post-session-delay", type=float, default=0.05, help="delay after each 0x10 step")
    parser.add_argument("--key-delay", type=float, default=0.05, help="delay before 0x27 SendKey")
    parser.add_argument("--request-stmin", type=float, default=0.0, help="minimum delay between outgoing ISO-TP CF frames")
    parser.add_argument("--nrc37-wait", type=float, default=2.0, help="base wait after NRC 0x37")
    parser.add_argument("--nrc37-retries", type=int, default=2, help="retry count for NRC 0x37")

    parser.add_argument("--padding", type=parse_byte, default=0x00, help="CAN padding byte")
    parser.add_argument("--fc-bs", type=parse_byte, default=0x00, help="FlowControl BlockSize sent to ECU")
    parser.add_argument("--fc-stmin", type=parse_byte, default=0x00, help="FlowControl STmin sent to ECU")

    parser.add_argument("--session-flow", help="optional non-interactive session flow, e.g. 03-41-60")
    parser.add_argument("--seed-subfn", type=parse_byte, help="optional non-interactive RequestSeed sub-function, e.g. 01")
    parser.add_argument("--seed-only", action="store_true", help="calculate key but do not transmit SendKey")
    parser.add_argument("--strict-session", action="store_true", help="fail on active-session NRC 0x7E/0x7F")
    parser.add_argument("--quiet-can", action="store_true", help="hide transmitted CAN frames")
    parser.add_argument("--verbose", action="store_true", help="show raw RX frames and digest for debugging")

    return parser


def validate_args(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    if not args.extended_id and (args.txid > 0x7FF or args.rxid > 0x7FF):
        parser.error("standard CAN IDs must be <= 0x7FF; use --extended-id for 29-bit IDs")
    if args.timeout <= 0:
        parser.error("--timeout must be > 0")
    if args.response_pending_timeout <= 0:
        parser.error("--response-pending-timeout must be > 0")
    for field in ["post_session_delay", "key_delay", "request_stmin", "nrc37_wait"]:
        if getattr(args, field) < 0:
            parser.error(f"--{field.replace('_', '-')} must be >= 0")
    if args.nrc37_retries < 0:
        parser.error("--nrc37-retries must be >= 0")


def open_bus(args: argparse.Namespace, log: Log) -> Tuple[Any, Any]:
    can_module = import_python_can()
    log.info(f"Connecting to {args.channel}...")
    try:
        bus = can_module.interface.Bus(channel=args.channel, interface=args.interface)
    except TypeError:
        bus = can_module.interface.Bus(channel=args.channel, bustype=args.interface)
    return can_module, bus


def main() -> int:
    parser = build_arg_parser()
    args = parser.parse_args()
    validate_args(parser, args)

    log = Log(verbose=args.verbose, show_tx_can=not args.quiet_can)

    if args.session_flow:
        session_flow_text = args.session_flow
    else:
        session_flow_text = input("Input session flow: ").strip()

    try:
        session_flow = parse_session_flow(session_flow_text)
    except Exception as exc:
        print(f"[abort] invalid session flow: {exc}", file=sys.stderr)
        return 2

    if args.seed_subfn is not None:
        seed_subfn = args.seed_subfn
    else:
        try:
            seed_subfn = parse_byte(input("Input RequestSeed sub-function: ").strip())
        except Exception as exc:
            print(f"[abort] invalid RequestSeed sub-function: {exc}", file=sys.stderr)
            return 2

    if seed_subfn % 2 == 0:
        log.info("Warning: RequestSeed sub-function is normally odd. Even values usually mean SendKey.")

    try:
        can_module, bus = open_bus(args, log)
    except Exception as exc:
        print(f"[abort] cannot open CAN bus: {exc}", file=sys.stderr)
        return 1

    isotp = IsoTp(
        bus=bus,
        can_module=can_module,
        txid=args.txid,
        rxid=args.rxid,
        log=log,
        extended_id=args.extended_id,
        pad=args.padding,
        fc_bs=args.fc_bs,
        fc_stmin=args.fc_stmin,
        request_stmin=args.request_stmin,
    )

    try:
        rc = run_exchange(isotp, session_flow, seed_subfn, args, log)
    except KeyboardInterrupt:
        log.info("Interrupted by user")
        rc = 130
    finally:
        try:
            bus.shutdown()
        except Exception:
            pass

    log.info("Done" if rc == 0 else f"Done with failure rc={rc}")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
