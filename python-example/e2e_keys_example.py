"""Register, rotate and remove end-to-end encryption keys from Python.

Two routers share one key id. The sender seals a RequireOn data type; the
receiver opens it with the same key. Rotating or removing the key makes the
receiver reject the frame, exactly as the Rust and C bindings do.

Keys are `bytes` or `bytearray` (never `str`) and are never printed. Load real
keys from your key exchange or secret store; the value below is a demo only.
"""
from __future__ import annotations

import os

import sedsnet as seds

KEY_ID = 7


def main() -> None:
    sink = seds.register_endpoint(seds.endpoint_identity("EXAMPLE_SINK"), "EXAMPLE_SINK")
    secret_ty = seds.register_data_type(
        seds.data_type_identity("EXAMPLE_SECRET"), "EXAMPLE_SECRET",
        True, 4, 2, 0, [sink],             # 4 x UInt8, Data class
        e2e_encryption=seds.E2E_REQUIRE_ON,
    )

    # A bytearray can be wiped by the caller after registration; SEDSnet keeps
    # its own copy (a 32-byte key is used as is, other lengths >= 16 are hashed).
    key = bytearray(os.urandom(32))
    seds.crypto_register_software_key(KEY_ID, key)
    key[:] = bytes(len(key))
    assert seds.crypto_software_key_registered(KEY_ID)

    wire: list[bytes] = []
    sender = seds.Router(e2e_mode=seds.ROUTER_E2E_REQUIRED_ONLY, e2e_key_id=KEY_ID)
    sender.set_sender_id("EXAMPLE_TX")
    sender.add_side_packed("radio", lambda frame: wire.append(bytes(frame)))

    received: list[bytes] = []
    receiver = seds.Router(
        handlers=[(sink, lambda pkt: received.append(bytes(pkt.payload)), None)],
        e2e_mode=seds.ROUTER_E2E_REQUIRED_ONLY, e2e_key_id=KEY_ID,
    )
    radio = receiver.add_side_packed("radio", lambda frame: None)

    sender.log_bytes(secret_ty, b"\x01\x02\x03\x04")
    sender.process_all_queues()
    sealed = next(f for f in wire if seds.peek_header_py(f)["ty"] == secret_ty)
    receiver.receive_packed_from_side(radio, sealed)
    receiver.process_all_queues()
    print("decrypted payload:", received[-1].hex())

    # Rotate: register a new key under the same id. Frames sealed with the old
    # key no longer authenticate.
    seds.crypto_register_software_key(KEY_ID, os.urandom(32))
    try:
        fresh = seds.Router(handlers=[(sink, lambda pkt: None, None)],
                            e2e_mode=seds.ROUTER_E2E_REQUIRED_ONLY, e2e_key_id=KEY_ID)
        side = fresh.add_side_packed("radio", lambda frame: None)
        fresh.receive_packed_from_side(side, sealed)
        fresh.process_all_queues()
    except RuntimeError as err:
        print("old frame rejected after rotation:", err)

    # Remove: the key is wiped and RequireOn traffic fails closed.
    assert seds.crypto_remove_software_key(KEY_ID)
    try:
        sender.log_bytes(secret_ty, b"\x05\x06\x07\x08")
    except RuntimeError as err:
        print("send refused without a key:", err)

    # Hardware or OS crypto can be supplied as Python callables instead:
    #   seds.crypto_register_provider(seal, open)
    # seal(key_id, nonce, aad, plaintext) -> (ciphertext, tag)
    # open(key_id, nonce, aad, ciphertext, tag) -> plaintext


if __name__ == "__main__":
    main()
