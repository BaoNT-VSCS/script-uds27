#!/usr/bin/env python3
"""
session_flow_observer_v2.py

UDS DiagnosticSessionControl (0x10) flow observer.

Scope:
- Opens user-provided diagnostic session flow only.
- Does not request seed (0x27), calculate key, or send key.
- Adapts timeout/delay when ECU returns timing-related NRCs or when no response is observed.
- Optionally observes CAN traffic before/after each session step to compare visible vehicle/ECU reactions.
- Can export a compact JSON result for later report/replay comparison.

Use only on an ECU, simulator, or bench that you are authorized to test.
Do not run on a moving vehicle or on safety-critical systems in normal operation.

Examples:
    python3 session_flow_observer_v2.py -c can0 -t 693 -r 613
    Input session flow: 01-02-03

    python3 session_flow_observer_v2.py -c can0 -t 693 -r 613 --session-flow 02 --baseline-window 1 --observe-window 2 --observe-exclude-diag

    python3 session_flow_observer_v2.py -c can0 -t 693 -r 613 --session-flow 01-02-03 --json-log session_result.json
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple


VERSION = "1.1.0-session-flow-observer"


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
    0x37: "requiredTimeDelayNotExpired",
    0x70: "uploadDownloadNotAccepted",
    0x78: "responsePending",
    0x7E: "subFunctionNotSupportedInActiveSession",
    0x7F: "serviceNotSupportedInActiveSession",
}

TIMING_NRC = {0x21, 0x37, 0x78}
NON_TIMING_NRC = {0x11, 0x12, 0x13, 0x22, 0x24, 0x31, 0x33, 0x7E, 0x7F}


class UdsError(Exception):
    pass


@dataclass
class TimingProfile:
    """Mutable timing settings adapted during the session flow."""

    timeout: float = 1.0
    response_pending_timeout: float = 5.0
    post_session_delay: float = 0.05
    retry_delay: float = 0.25
    max_timeout: float = 5.0
    max_response_pending_timeout: float = 20.0
    max_post_session_delay: float = 3.0
    max_retry_delay: float = 5.0

    def bump_after_timeout(self) -> None:
        self.timeout = min(self.max_timeout, max(self.timeout * 1.6, self.timeout + 0.25))
        self.retry_delay = min(self.max_retry_delay, max(self.retry_delay * 1.5, self.retry_delay + 0.20))
        self.post_session_delay = min(self.max_post_session_delay, max(self.post_session_delay * 1.5, self.post_session_delay + 0.05))

    def bump_after_busy(self) -> None:
        self.retry_delay = min(self.max_retry_delay, max(self.retry_delay * 1.7, self.retry_delay + 0.30))
        self.post_session_delay = min(self.max_post_session_delay, max(self.post_session_delay * 1.5, self.post_session_delay + 0.10))

    def bump_after_required_delay(self) -> None:
        self.retry_delay = min(self.max_retry_delay, max(self.retry_delay * 2.0, self.retry_delay + 1.0))
        self.post_session_delay = min(self.max_post_session_delay, max(self.post_session_delay * 1.7, self.post_session_delay + 0.50))

    def apply_ecu_session_timing(self, p2_s: float, p2_star_s: float) -> None:
        # Give margins because python-can scheduling and a loaded vehicle bus are not deterministic.
        self.timeout = min(self.max_timeout, max(self.timeout, p2_s + 0.20, p2_s * 2.0))
        self.response_pending_timeout = min(
            self.max_response_pending_timeout,
            max(self.response_pending_timeout, p2_star_s + 0.50),
        )

    def as_dict(self) -> Dict[str, float]:
        return {
            "timeout_s": self.timeout,
            "response_pending_timeout_s": self.response_pending_timeout,
            "post_session_delay_s": self.post_session_delay,
            "retry_delay_s": self.retry_delay,
        }

    def short(self) -> str:
        return (
            f"timeout={self.timeout:.2f}s, pending={self.response_pending_timeout:.2f}s, "
            f"post-delay={self.post_session_delay:.2f}s, retry-delay={self.retry_delay:.2f}s"
        )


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
    if text.lower().startswith("0x"):
        text = text[2:]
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
class TrafficSnapshot:
    counts: Counter = field(default_factory=Counter)
    payload_counts: Counter = field(default_factory=Counter)
    samples: Dict[int, List[str]] = field(default_factory=lambda: defaultdict(list))

    def add(self, can_id: int, data: bytes, *, samples_per_id: int = 2) -> None:
        payload = data.hex().upper()
        self.counts[can_id] += 1
        self.payload_counts[(can_id, payload)] += 1
        if len(self.samples[can_id]) < samples_per_id and payload not in self.samples[can_id]:
            self.samples[can_id].append(payload)

    def is_empty(self) -> bool:
        return not bool(self.counts)

    def compact_counts(self, *, limit: int = 8) -> str:
        if not self.counts:
            return "no observed frames"
        return ", ".join(f"{can_id:X}:{count}" for can_id, count in self.counts.most_common(limit))

    def compact_payloads(self, *, limit: int = 5) -> str:
        if not self.counts:
            return "no payload samples"
        parts: List[str] = []
        for can_id, count in self.counts.most_common(limit):
            unique_count = sum(1 for (cid, _payload), _n in self.payload_counts.items() if cid == can_id)
            sample_text = "/".join(self.samples.get(can_id, []))
            parts.append(f"{can_id:X}:cnt={count},uniq={unique_count},sample={sample_text}")
        return "; ".join(parts)

    def counts_delta(self, baseline: "TrafficSnapshot") -> Counter:
        return self.counts - baseline.counts

    def new_ids(self, baseline: "TrafficSnapshot") -> List[int]:
        return sorted(set(self.counts) - set(baseline.counts))

    def to_dict(self, *, top_limit: int = 20) -> Dict[str, Any]:
        top_ids = self.counts.most_common(top_limit)
        return {
            "top_counts": [{"can_id": f"0x{can_id:X}", "count": count} for can_id, count in top_ids],
            "samples": {f"0x{can_id:X}": payloads for can_id, payloads in self.samples.items()},
        }


@dataclass
class UdsResult:
    positive: bool
    response: bytes = b""
    nrc: Optional[int] = None
    note: str = ""
    elapsed_s: float = 0.0
    timing_changed: bool = False
    suppressed_positive: bool = False

    def short(self) -> str:
        if self.positive and self.suppressed_positive:
            return "positive response suppressed; no negative observed"
        if self.positive:
            return "positive"
        if self.nrc is not None:
            return f"NRC {hx(self.nrc)} - {NRC_NAMES.get(self.nrc, 'unknownNRC')}"
        return self.note or "error"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "positive": self.positive,
            "response_hex": spaced(self.response) if self.response else "",
            "nrc": f"0x{self.nrc:02X}" if self.nrc is not None else None,
            "nrc_name": NRC_NAMES.get(self.nrc, None) if self.nrc is not None else None,
            "note": self.note,
            "elapsed_s": round(self.elapsed_s, 6),
            "timing_changed": self.timing_changed,
            "suppressed_positive": self.suppressed_positive,
        }


@dataclass
class StepRecord:
    step_index: int
    session_subfn: int
    attempts: int = 0
    final_result: Optional[UdsResult] = None
    observations: TrafficSnapshot = field(default_factory=TrafficSnapshot)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "step_index": self.step_index,
            "session_subfn": f"0x{self.session_subfn:02X}",
            "attempts": self.attempts,
            "final_result": self.final_result.to_dict() if self.final_result else None,
            "observations": self.observations.to_dict(),
        }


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

    def recv_can(self, timeout: float, *, filter_rxid: bool = True) -> Optional[Tuple[int, bytes]]:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            remaining = max(0.0, deadline - time.monotonic())
            msg = self.bus.recv(timeout=remaining)
            if msg is None:
                return None
            data = bytes(msg.data)
            if not filter_rxid or msg.arbitration_id == self.rxid:
                self.log.recv_raw(msg.arbitration_id, data)
                return msg.arbitration_id, data
            self.log.debug(f"Skip: {msg.arbitration_id:X}#{data.hex().upper()}")
        return None

    def flush_bus(self, seconds: float, *, exclude_tx_rx: bool = False, samples_per_id: int = 1) -> TrafficSnapshot:
        return self.observe_bus(seconds, exclude_tx_rx=exclude_tx_rx, samples_per_id=samples_per_id)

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

        fc_msg = self.recv_can(timeout=1.0)
        if fc_msg is None:
            raise TimeoutError("timeout waiting for FlowControl after FirstFrame")
        _, fc = fc_msg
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
                fc_msg = self.recv_can(timeout=1.0)
                if fc_msg is None:
                    raise TimeoutError("timeout waiting for next FlowControl")
                _, fc = fc_msg
                if len(fc) < 3 or (fc[0] >> 4) != 0x3 or (fc[0] & 0x0F) != 0x00:
                    raise UdsError(f"bad FlowControl: {bhex(fc)}")
                block_size = fc[1]
                stmin_s = max(self.request_stmin, self.stmin_to_seconds(fc[2]))
                sent_in_block = 0

    def send_flow_control(self) -> None:
        self.send_can(pad8([0x30, self.fc_bs, self.fc_stmin], self.pad))

    def recv_payload(self, timeout: float, *, frame_label: str = "Response") -> bytes:
        msg = self.recv_can(timeout=timeout)
        if msg is None:
            raise TimeoutError("timeout waiting for ISO-TP response")
        _, data = msg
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
                msg = self.recv_can(timeout=timeout)
                if msg is None:
                    raise TimeoutError("timeout waiting for ConsecutiveFrame")
                _, cf = msg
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

    def uds_request(self, payload: bytes, timing: TimingProfile, *, frame_label: str = "Response") -> bytes:
        self.send_payload(payload)

        deadline = time.monotonic() + timing.response_pending_timeout
        while True:
            remaining = max(0.0, min(timing.timeout, deadline - time.monotonic()))
            if remaining <= 0:
                raise TimeoutError("timeout waiting for final UDS response")
            response = self.recv_payload(timeout=remaining, frame_label=frame_label)
            self.log.debug(f"RX UDS: {spaced(response)}")

            if len(response) >= 3 and response[0] == 0x7F and response[1] == payload[0] and response[2] == 0x78:
                self.log.info("NRC 0x78 responsePending; waiting for final response...")
                continue

            return response

    def send_tester_present(self, *, suppress_positive: bool = True) -> None:
        subfn = 0x80 if suppress_positive else 0x00
        self.send_payload(bytes([0x3E, subfn]))

    def observe_bus(
        self,
        seconds: float,
        *,
        exclude_tx_rx: bool = False,
        samples_per_id: int = 2,
        tester_present_period: float = 0.0,
    ) -> TrafficSnapshot:
        snapshot = TrafficSnapshot()
        if seconds <= 0:
            return snapshot

        deadline = time.monotonic() + seconds
        next_tester_present = time.monotonic() + tester_present_period if tester_present_period > 0 else float("inf")

        while time.monotonic() < deadline:
            now = time.monotonic()
            if now >= next_tester_present:
                try:
                    self.send_tester_present(suppress_positive=True)
                except Exception as exc:
                    self.log.debug(f"TesterPresent send failed during observation: {exc}")
                next_tester_present = now + tester_present_period

            remaining = max(0.0, min(deadline - time.monotonic(), next_tester_present - time.monotonic()))
            msg = self.bus.recv(timeout=remaining)
            if msg is None:
                continue
            if exclude_tx_rx and msg.arbitration_id in {self.txid, self.rxid}:
                continue
            data = bytes(msg.data)
            snapshot.add(msg.arbitration_id, data, samples_per_id=samples_per_id)
            if self.log.verbose:
                print(f"Observe: {msg.arbitration_id:X}#{data.hex().upper()}", flush=True)
        return snapshot


def parse_diagnostic_session_timing(response: bytes) -> Optional[Tuple[float, float]]:
    """
    Positive 0x10 response may contain:
      50 <session> <P2_hi> <P2_lo> <P2*_hi> <P2*_lo>
    Common interpretation:
      P2Server_max: milliseconds
      P2*Server_max: 10 ms units
    """
    if len(response) < 6 or response[0] != 0x50:
        return None
    p2_ms = int.from_bytes(response[2:4], "big")
    p2_star_10ms = int.from_bytes(response[4:6], "big")
    return p2_ms / 1000.0, p2_star_10ms / 100.0


def parse_uds_response(response: bytes, service_id: int, subfn: int, elapsed_s: float) -> UdsResult:
    if not response:
        return UdsResult(False, response=response, note="empty response", elapsed_s=elapsed_s)

    if response[0] == 0x7F:
        nrc = response[2] if len(response) >= 3 else None
        return UdsResult(False, response=response, nrc=nrc, note="negative response", elapsed_s=elapsed_s)

    expected_sid = (service_id + 0x40) & 0xFF
    if response[0] != expected_sid:
        return UdsResult(
            False,
            response=response,
            note=f"unexpected SID {hx(response[0])}, expected {hx(expected_sid)}",
            elapsed_s=elapsed_s,
        )

    expected_subfn = subfn & 0x7F if (subfn & 0x80) else subfn
    if len(response) >= 2 and response[1] not in {subfn, expected_subfn}:
        return UdsResult(
            False,
            response=response,
            note=f"sub-function mismatch {hx(response[1])}, expected {hx(expected_subfn)}",
            elapsed_s=elapsed_s,
        )

    return UdsResult(True, response=response, note="positive response", elapsed_s=elapsed_s)


def uds_call(isotp: IsoTp, service_id: int, subfn: int, timing: TimingProfile, log: Log, args: argparse.Namespace) -> UdsResult:
    payload = bytes([service_id, subfn])
    suppress_positive = bool(subfn & 0x80)
    start = time.monotonic()
    try:
        if suppress_positive:
            isotp.send_payload(payload)
            watch = min(max(args.suppress_negative_watch, 0.05), timing.timeout)
            try:
                response = isotp.recv_payload(timeout=watch, frame_label="Session")
            except TimeoutError:
                elapsed_s = time.monotonic() - start
                return UdsResult(
                    True,
                    response=b"",
                    note="suppressPosRspMsgIndicationBit set; no negative response observed",
                    elapsed_s=elapsed_s,
                    suppressed_positive=True,
                )
        else:
            response = isotp.uds_request(payload, timing, frame_label="Session")

        elapsed_s = time.monotonic() - start
        result = parse_uds_response(response, service_id, subfn, elapsed_s)

        if result.positive and service_id == 0x10 and not result.suppressed_positive:
            parsed = parse_diagnostic_session_timing(response)
            if parsed is not None:
                p2_s, p2_star_s = parsed
                timing.apply_ecu_session_timing(p2_s, p2_star_s)
                result.timing_changed = True
                log.info(
                    f"ECU timing: P2={p2_s * 1000:.0f}ms, "
                    f"P2*={p2_star_s:.2f}s -> {timing.short()}"
                )

        return result
    except TimeoutError as exc:
        elapsed_s = time.monotonic() - start
        return UdsResult(False, note=f"TimeoutError: {exc}", elapsed_s=elapsed_s)
    except Exception as exc:
        elapsed_s = time.monotonic() - start
        return UdsResult(False, note=f"{type(exc).__name__}: {exc}", elapsed_s=elapsed_s)


def maybe_flush_before_request(isotp: IsoTp, args: argparse.Namespace, log: Log) -> None:
    if args.pre_request_flush <= 0:
        return
    flushed = isotp.flush_bus(
        args.pre_request_flush,
        exclude_tx_rx=False,
        samples_per_id=1,
    )
    if not flushed.is_empty():
        log.debug(f"Flushed before request: {flushed.compact_counts(limit=args.observe_top)}")


def open_session_step(
    isotp: IsoTp,
    step_index: int,
    session_subfn: int,
    timing: TimingProfile,
    args: argparse.Namespace,
    log: Log,
) -> StepRecord:
    record = StepRecord(step_index=step_index, session_subfn=session_subfn)

    for attempt in range(1, args.max_attempts + 1):
        record.attempts = attempt
        log.info(f"\n[{step_index}] Request session 0x{session_subfn:02X} attempt {attempt}/{args.max_attempts}")
        log.info(f"Timing before request: {timing.short()}")

        maybe_flush_before_request(isotp, args, log)
        result = uds_call(isotp, 0x10, session_subfn, timing, log, args)
        record.final_result = result

        if result.positive:
            response_text = spaced(result.response) if result.response else result.note
            log.info(f"Session 0x{session_subfn:02X} positive: {response_text} ({result.elapsed_s:.3f}s)")
            if args.observe_window > 0:
                log.info(f"Observing CAN traffic for {args.observe_window:.2f}s after session 0x{session_subfn:02X}...")
                record.observations = isotp.observe_bus(
                    args.observe_window,
                    exclude_tx_rx=args.observe_exclude_diag,
                    samples_per_id=args.observe_samples_per_id,
                    tester_present_period=args.tester_present_period,
                )
                log.info(f"Observed IDs: {record.observations.compact_counts(limit=args.observe_top)}")
                if args.show_payload_samples:
                    log.info(f"Payload samples: {record.observations.compact_payloads(limit=args.observe_top)}")
            if timing.post_session_delay > 0:
                log.info(f"Post-session delay {timing.post_session_delay:.2f}s")
                time.sleep(timing.post_session_delay)
            return record

        log.info(f"Session 0x{session_subfn:02X} result: {result.short()} ({result.elapsed_s:.3f}s)")

        if result.nrc == 0x21:
            timing.bump_after_busy()
            log.info(f"busyRepeatRequest -> retry after {timing.retry_delay:.2f}s; {timing.short()}")
            time.sleep(timing.retry_delay)
            continue

        if result.nrc == 0x37:
            timing.bump_after_required_delay()
            log.info(f"requiredTimeDelayNotExpired -> retry after {timing.retry_delay:.2f}s; {timing.short()}")
            time.sleep(timing.retry_delay)
            continue

        if result.nrc == 0x22:
            log.info("conditionsNotCorrect -> timing retry is usually not useful; check ignition, gear, speed, voltage, or ECU precondition.")
            return record

        if result.nrc in NON_TIMING_NRC:
            log.info("Non-timing NRC; retry is usually not useful unless vehicle state or active session changes.")
            return record

        # Timeout or transport-level error: increase timing and retry.
        if result.nrc is None and attempt < args.max_attempts:
            timing.bump_after_timeout()
            log.info(f"No valid UDS response -> adaptive retry; {timing.short()}")
            time.sleep(timing.retry_delay)
            continue

        return record

    return record


def reset_to_default_session(isotp: IsoTp, timing: TimingProfile, args: argparse.Namespace, log: Log) -> None:
    log.info("Reset-between enabled: requesting default session 0x01 before next test step")
    maybe_flush_before_request(isotp, args, log)
    result = uds_call(isotp, 0x10, 0x01, timing, log, args)
    log.info(f"Reset result: {result.short()} {spaced(result.response) if result.response else ''}".rstrip())
    if args.reset_delay > 0:
        time.sleep(args.reset_delay)


def run_session_flow(isotp: IsoTp, session_flow: List[int], args: argparse.Namespace, log: Log) -> Tuple[int, Dict[str, Any]]:
    timing = TimingProfile(
        timeout=args.timeout,
        response_pending_timeout=args.response_pending_timeout,
        post_session_delay=args.post_session_delay,
        retry_delay=args.retry_delay,
        max_timeout=args.max_timeout,
        max_response_pending_timeout=args.max_response_pending_timeout,
        max_post_session_delay=args.max_post_session_delay,
        max_retry_delay=args.max_retry_delay,
    )

    log.info(f"Running session-only flow: {' -> '.join(f'0x{s:02X}' for s in session_flow)}")
    log.info("Removed logic: no 0x27 RequestSeed, no key calculation, no SendKey.")

    baseline = TrafficSnapshot()
    if args.baseline_window > 0:
        log.info(f"Collecting passive baseline for {args.baseline_window:.2f}s...")
        baseline = isotp.observe_bus(
            args.baseline_window,
            exclude_tx_rx=args.observe_exclude_diag,
            samples_per_id=args.observe_samples_per_id,
        )
        log.info(f"Baseline IDs: {baseline.compact_counts(limit=args.observe_top)}")
        if args.show_payload_samples:
            log.info(f"Baseline payload samples: {baseline.compact_payloads(limit=args.observe_top)}")

    records: List[StepRecord] = []
    rc = 0

    for idx, session_subfn in enumerate(session_flow, start=1):
        if args.reset_between and idx > 1:
            reset_to_default_session(isotp, timing, args, log)

        record = open_session_step(isotp, idx, session_subfn, timing, args, log)
        records.append(record)
        result = record.final_result

        if result is None or not result.positive:
            rc = 1
            if args.strict:
                break
            log.info("Continuing because observer mode is non-strict by default.")

    log.info("\nSummary")
    for record in records:
        result = record.final_result
        if result is None:
            status = "no result"
        elif result.positive:
            response_text = spaced(result.response) if result.response else result.note
            status = f"OK response={response_text} elapsed={result.elapsed_s:.3f}s"
        else:
            status = f"FAIL {result.short()} elapsed={result.elapsed_s:.3f}s"
        log.info(f"- step {record.step_index}: session 0x{record.session_subfn:02X}, attempts={record.attempts}, {status}")

        if args.baseline_window > 0 and not record.observations.is_empty():
            delta = record.observations.counts_delta(baseline)
            new_ids = record.observations.new_ids(baseline)
            if delta:
                log.info(
                    "  traffic increase vs baseline: "
                    + ", ".join(f"{can_id:X}:{count}" for can_id, count in delta.most_common(args.observe_top))
                )
            if new_ids:
                log.info("  new IDs vs baseline: " + ", ".join(f"{can_id:X}" for can_id in new_ids[:args.observe_top]))

    result_json = {
        "version": VERSION,
        "channel": args.channel,
        "interface": args.interface,
        "txid": f"0x{args.txid:X}",
        "rxid": f"0x{args.rxid:X}",
        "session_flow": [f"0x{s:02X}" for s in session_flow],
        "final_timing": timing.as_dict(),
        "baseline": baseline.to_dict(),
        "steps": [record.to_dict() for record in records],
        "return_code": rc,
    }
    return rc, result_json


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="session_flow_observer_v2",
        description="UDS 0x10 DiagnosticSessionControl flow observer without seed/key logic.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")

    parser.add_argument("-c", "--channel", default="can0", help="CAN channel, e.g. can0")
    parser.add_argument("-t", "--txid", type=parse_can_id, help="tester request CAN ID, hex; example: 693")
    parser.add_argument("-r", "--rxid", type=parse_can_id, help="ECU response CAN ID / tester RX ID, hex; example: 613")
    parser.add_argument("--interface", default="socketcan", help="python-can interface")
    parser.add_argument("--extended-id", action="store_true", help="use 29-bit CAN identifiers")

    parser.add_argument("--session-flow", help="optional non-interactive session flow, e.g. 01-02-03 or 03 02")
    parser.add_argument("--strict", action="store_true", help="stop on the first failed session step")
    parser.add_argument("--reset-between", action="store_true", help="request default session 0x01 before each step after the first")
    parser.add_argument("--reset-delay", type=float, default=0.20, help="delay after reset-between request")

    parser.add_argument("--timeout", type=float, default=1.0, help="initial per-frame response timeout in seconds")
    parser.add_argument("--response-pending-timeout", type=float, default=5.0, help="initial max wait after NRC 0x78")
    parser.add_argument("--post-session-delay", type=float, default=0.05, help="initial delay after each session step")
    parser.add_argument("--retry-delay", type=float, default=0.25, help="initial retry delay for timing-related errors")
    parser.add_argument("--max-attempts", type=int, default=4, help="max attempts per session step")
    parser.add_argument("--max-timeout", type=float, default=5.0, help="adaptive cap for per-frame timeout")
    parser.add_argument("--max-response-pending-timeout", type=float, default=20.0, help="adaptive cap for NRC 0x78 wait")
    parser.add_argument("--max-post-session-delay", type=float, default=3.0, help="adaptive cap for post-session delay")
    parser.add_argument("--max-retry-delay", type=float, default=5.0, help="adaptive cap for retry delay")
    parser.add_argument("--suppress-negative-watch", type=float, default=0.30, help="watch window for negative response when subfunction has bit 0x80 set")

    parser.add_argument("--padding", type=parse_byte, default=0x00, help="CAN padding byte")
    parser.add_argument("--fc-bs", type=parse_byte, default=0x00, help="FlowControl BlockSize sent to ECU")
    parser.add_argument("--fc-stmin", type=parse_byte, default=0x00, help="FlowControl STmin sent to ECU")
    parser.add_argument("--request-stmin", type=float, default=0.0, help="minimum delay between outgoing ISO-TP CF frames")

    parser.add_argument("--pre-request-flush", type=float, default=0.0, help="drain already queued CAN frames before each request, seconds")
    parser.add_argument("--baseline-window", type=float, default=0.0, help="passive CAN observation before flow, seconds")
    parser.add_argument("--observe-window", type=float, default=0.0, help="passive CAN observation after each positive session, seconds")
    parser.add_argument("--observe-exclude-diag", action="store_true", help="exclude diagnostic tx/rx IDs from observation summary")
    parser.add_argument("--observe-top", type=int, default=8, help="number of top observed CAN IDs shown in summary")
    parser.add_argument("--observe-samples-per-id", type=int, default=2, help="number of payload samples kept per observed CAN ID")
    parser.add_argument("--show-payload-samples", action="store_true", help="show sample payloads for observed CAN IDs")
    parser.add_argument("--tester-present-period", type=float, default=0.0, help="send 3E 80 periodically during observation; disabled by default")

    parser.add_argument("--json-log", help="write result summary to JSON file")
    parser.add_argument("--quiet-can", action="store_true", help="hide transmitted CAN frames")
    parser.add_argument("--verbose", action="store_true", help="show raw RX/observed frames")

    return parser


def prompt_for_missing_ids(args: argparse.Namespace) -> None:
    if args.txid is None:
        args.txid = parse_can_id(input("Input tester request CAN ID (-t): ").strip())
    if args.rxid is None:
        args.rxid = parse_can_id(input("Input ECU response CAN ID (-r): ").strip())


def validate_args(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    prompt_for_missing_ids(args)

    if not args.extended_id and (args.txid > 0x7FF or args.rxid > 0x7FF):
        parser.error("standard CAN IDs must be <= 0x7FF; use --extended-id for 29-bit IDs")
    for name in [
        "timeout",
        "response_pending_timeout",
        "post_session_delay",
        "retry_delay",
        "max_timeout",
        "max_response_pending_timeout",
        "max_post_session_delay",
        "max_retry_delay",
        "request_stmin",
        "baseline_window",
        "observe_window",
        "pre_request_flush",
        "reset_delay",
        "suppress_negative_watch",
        "tester_present_period",
    ]:
        if getattr(args, name) < 0:
            parser.error(f"--{name.replace('_', '-')} must be >= 0")
    if args.timeout <= 0:
        parser.error("--timeout must be > 0")
    if args.response_pending_timeout <= 0:
        parser.error("--response-pending-timeout must be > 0")
    if args.max_attempts <= 0:
        parser.error("--max-attempts must be > 0")
    if args.observe_top <= 0:
        parser.error("--observe-top must be > 0")
    if args.observe_samples_per_id < 0:
        parser.error("--observe-samples-per-id must be >= 0")


def open_bus(args: argparse.Namespace, log: Log) -> Tuple[Any, Any]:
    can_module = import_python_can()
    log.info(f"Connecting to {args.channel}...")
    try:
        bus = can_module.interface.Bus(channel=args.channel, interface=args.interface)
    except TypeError:
        bus = can_module.interface.Bus(channel=args.channel, bustype=args.interface)
    return can_module, bus


def write_json_log(path_text: str, payload: Dict[str, Any]) -> None:
    path = Path(path_text)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")


def main() -> int:
    parser = build_arg_parser()
    args = parser.parse_args()

    try:
        validate_args(parser, args)
    except argparse.ArgumentTypeError as exc:
        print(f"[abort] invalid argument: {exc}", file=sys.stderr)
        return 2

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

    result_json: Dict[str, Any] = {}
    try:
        rc, result_json = run_session_flow(isotp, session_flow, args, log)
    except KeyboardInterrupt:
        log.info("Interrupted by user")
        rc = 130
    finally:
        try:
            bus.shutdown()
        except Exception:
            pass

    if args.json_log and result_json:
        try:
            write_json_log(args.json_log, result_json)
            log.info(f"JSON log written: {args.json_log}")
        except Exception as exc:
            log.info(f"Failed to write JSON log: {exc}")
            rc = rc or 1

    log.info("Done" if rc == 0 else f"Done with observation failures rc={rc}")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
