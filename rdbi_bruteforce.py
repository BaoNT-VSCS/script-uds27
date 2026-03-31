#!/usr/bin/env python3
import can
import time
import os
import string

# ====== CAN / UDS CONFIG ======
CAN_IFACE = "vcan0"
REQ_ID = 0x7E0      # tester -> ECU
RESP_ID = 0x7E8     # ECU -> tester


TIMEOUT = 0.10
INTER_REQ_DELAY = 0.01
KEEPALIVE_EVERY = 100

OUT_DIR = "rdbi_dump"
OUT_TXT = os.path.join(OUT_DIR, "rdbi_hits.txt")


def clean_ascii(data: bytes) -> str:
    s = data.decode("utf-8", errors="ignore")
    return "".join(ch for ch in s if ch in string.printable).strip()


def drain_bus(bus, duration=0.01):
    end = time.time() + duration
    while time.time() < end:
        msg = bus.recv(timeout=0.001)
        if msg is None:
            break


def send_single_frame(bus, arb_id, payload):
    if len(payload) > 7:
        raise ValueError("Single-frame payload too long")
    data = [len(payload)] + list(payload)
    data += [0x00] * (8 - len(data))
    msg = can.Message(arbitration_id=arb_id, data=data, is_extended_id=False)
    bus.send(msg)


def recv_uds_payload(bus, timeout=TIMEOUT):
    deadline = time.time() + timeout

    while time.time() < deadline:
        remaining = max(0.001, deadline - time.time())
        msg = bus.recv(timeout=remaining)
        if msg is None:
            return None

        if msg.arbitration_id != RESP_ID:
            continue

        data = bytes(msg.data)
        pci_type = data[0] >> 4

        # ---- Single Frame ----
        if pci_type == 0x0:
            sf_len = data[0] & 0x0F
            payload = data[1:1 + sf_len]

            # response pending: 7F 22 78
            if len(payload) >= 3 and payload[0] == 0x7F and payload[2] == 0x78:
                continue

            return payload

        # ---- First Frame ----
        elif pci_type == 0x1:
            total_len = ((data[0] & 0x0F) << 8) | data[1]
            payload = bytearray(data[2:])  # first 6 payload bytes

            # Flow Control: Continue To Send
            fc = can.Message(
                arbitration_id=REQ_ID,
                data=[0x30, 0x00, 0x00, 0, 0, 0, 0, 0],
                is_extended_id=False
            )
            bus.send(fc)

            expected_sn = 1

            while len(payload) < total_len and time.time() < deadline:
                remaining = max(0.001, deadline - time.time())
                cf = bus.recv(timeout=remaining)
                if cf is None:
                    break
                if cf.arbitration_id != RESP_ID:
                    continue

                cdata = bytes(cf.data)
                if (cdata[0] >> 4) != 0x2:
                    continue

                sn = cdata[0] & 0x0F
                if sn != (expected_sn & 0x0F):
                    break

                payload.extend(cdata[1:])
                expected_sn += 1

            return bytes(payload[:total_len])

    return None


def enter_default_session(bus):
    send_single_frame(bus, REQ_ID, [0x10, 0x01])
    resp = recv_uds_payload(bus, timeout=0.2)
    return resp


def tester_present(bus):
    send_single_frame(bus, REQ_ID, [0x3E, 0x00])
    return recv_uds_payload(bus, timeout=0.05)


def read_did(bus, did):
    hi = (did >> 8) & 0xFF
    lo = did & 0xFF

    drain_bus(bus, duration=0.002)
    send_single_frame(bus, REQ_ID, [0x22, hi, lo])

    resp = recv_uds_payload(bus, timeout=TIMEOUT)
    return resp


def main():
    os.makedirs(OUT_DIR, exist_ok=True)

    bus = can.interface.Bus(channel=CAN_IFACE, interface="socketcan")

    print(f"[*] Using {CAN_IFACE}, request=0x{REQ_ID:03X}, response=0x{RESP_ID:03X}")

    print("[*] Entering default session...")
    sess = enter_default_session(bus)
    if sess:
        print(f"[+] Session response: {sess.hex()}")
    else:
        print("[!] No session response, continuing anyway")

    print("[*] Sending tester present...")
    tp = tester_present(bus)
    if tp:
        print(f"[+] TesterPresent response: {tp.hex()}")

    hit_count = 0

    with open(OUT_TXT, "w", encoding="utf-8") as out:
        out.write("# DID brute-force results\n")

        for did in range(0x0000, 0x10000):
            if did % KEEPALIVE_EVERY == 0 and did != 0:
                tester_present(bus)

            resp = read_did(bus, did)
            time.sleep(INTER_REQ_DELAY)

            if resp is None:
                continue

            # Positive response for 0x22 is 0x62
            if len(resp) >= 3 and resp[0] == 0x62:
                did_hi = resp[1]
                did_lo = resp[2]
                data = resp[3:]

                ascii_view = clean_ascii(data)
                line = (
                    f"[+] DID 0x{did:04X} -> resp={resp.hex()} "
                    f"data_hex={data.hex()} ascii={ascii_view!r}"
                )
                print(line)
                out.write(line + "\n")
                out.flush()

                # save raw data per DID
                with open(os.path.join(OUT_DIR, f"did_{did:04X}.bin"), "wb") as f:
                    f.write(data)

                hit_count += 1

            elif len(resp) >= 3 and resp[0] == 0x7F and resp[1] == 0x22:
                pass

            else:
                line = f"[?] DID 0x{did:04X} -> raw={resp.hex()}"
                print(line)
                out.write(line + "\n")
                out.flush()

    print(f"[*] Done. Hits: {hit_count}")
    print(f"[*] Results saved to: {OUT_TXT}")


if __name__ == "__main__":
    main()