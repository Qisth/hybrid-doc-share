import os
import struct

import oqs
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519, x448
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.crypto_suites import CONTEXT_PREFIX, DEFAULT_SUITE_NAME, get_suite, get_suite_by_id

MAGIC = b"HQ"
VERSION = 0x02


def _gen_classic_keypair(alg: str) -> tuple[str, str]:
    if alg == "x25519":
        priv = x25519.X25519PrivateKey.generate()
    elif alg == "x448":
        priv = x448.X448PrivateKey.generate()
    else:
        raise ValueError(f"Algoritma klasik tidak didukung: {alg}")

    pub_hex = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()
    priv_hex = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    ).hex()
    return pub_hex, priv_hex


def _encap_classic(alg: str, peer_pub_hex: str) -> tuple[bytes, bytes]:
    peer_bytes = bytes.fromhex(peer_pub_hex)
    if alg == "x25519":
        peer_pub = x25519.X25519PublicKey.from_public_bytes(peer_bytes)
        eph_priv = x25519.X25519PrivateKey.generate()
    elif alg == "x448":
        peer_pub = x448.X448PublicKey.from_public_bytes(peer_bytes)
        eph_priv = x448.X448PrivateKey.generate()
    else:
        raise ValueError(f"Algoritma klasik tidak didukung: {alg}")

    ct_classic = eph_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    shared_classic = eph_priv.exchange(peer_pub)
    return ct_classic, shared_classic


def _decap_classic(alg: str, priv_hex: str, ct_classic: bytes) -> bytes:
    priv_bytes = bytes.fromhex(priv_hex)
    if alg == "x25519":
        priv = x25519.X25519PrivateKey.from_private_bytes(priv_bytes)
        eph_pub = x25519.X25519PublicKey.from_public_bytes(ct_classic)
    elif alg == "x448":
        priv = x448.X448PrivateKey.from_private_bytes(priv_bytes)
        eph_pub = x448.X448PublicKey.from_public_bytes(ct_classic)
    else:
        raise ValueError(f"Algoritma klasik tidak didukung: {alg}")

    return priv.exchange(eph_pub)


def generate_keypair(suite_name: str = DEFAULT_SUITE_NAME) -> dict:
    suite = get_suite(suite_name)
    pub: dict[str, str] = {"suite": suite.name}
    priv: dict[str, str] = {"suite": suite.name}

    if suite.classic_alg:
        c_pub, c_priv = _gen_classic_keypair(suite.classic_alg)
        pub["classic_pub"] = c_pub
        priv["classic_priv"] = c_priv

    if suite.pqc_alg:
        with oqs.KeyEncapsulation(suite.pqc_alg) as kem:
            kem_pub = kem.generate_keypair()
            kem_priv = kem.export_secret_key()
        pub["pqc_pub"] = kem_pub.hex()
        priv["pqc_priv"] = kem_priv.hex()

    return {"public": pub, "private": priv}


def _derive_session_key(
    shared_classic: bytes,
    shared_pqc: bytes,
    suite_name: str,
    recipient_id: str,
) -> bytes:
    ikm = shared_classic + shared_pqc
    if not ikm:
        raise ValueError("Tidak ada shared secret yang dihasilkan.")
    info = (
        CONTEXT_PREFIX
        + f"|suite={suite_name}|rcpt={recipient_id}".encode("utf-8")
    )
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=info,
    ).derive(ikm)


def encrypt_payload(
    plaintext: bytes,
    recipient_pub: dict,
    recipient_id: str,
    suite_name: str = DEFAULT_SUITE_NAME,
) -> bytes:
    suite = get_suite(suite_name)
    shared_classic = b""
    shared_pqc = b""
    ct_classic = b""
    ct_pqc = b""

    if suite.classic_alg:
        if "classic_pub" not in recipient_pub:
            raise ValueError("Kunci publik klasik penerima tidak tersedia.")
        ct_classic, shared_classic = _encap_classic(
            suite.classic_alg, recipient_pub["classic_pub"]
        )

    if suite.pqc_alg:
        if "pqc_pub" not in recipient_pub:
            raise ValueError("Kunci publik PQC penerima tidak tersedia.")
        with oqs.KeyEncapsulation(suite.pqc_alg) as kem:
            ct_pqc, shared_pqc = kem.encap_secret(bytes.fromhex(recipient_pub["pqc_pub"]))

    session_key = _derive_session_key(
        shared_classic, shared_pqc, suite.name, recipient_id
    )
    nonce = os.urandom(12)
    ciphertext_and_tag = AESGCM(session_key).encrypt(nonce, plaintext, None)

    header = MAGIC + struct.pack(
        "!BBHI", VERSION, suite.suite_id, len(ct_classic), len(ct_pqc)
    )
    return header + ct_classic + ct_pqc + nonce + ciphertext_and_tag


def decrypt_payload(
    package: bytes,
    recipient_priv: dict,
    recipient_id: str,
) -> tuple[bytes, str]:
    min_header_len = 2 + 1 + 1 + 2 + 4
    if len(package) < min_header_len + 12 + 16:
        raise ValueError("Paket terenkripsi terlalu pendek atau rusak.")

    if package[:2] != MAGIC:
        raise ValueError("Header magic tidak valid.")

    ver, suite_id, ct_classic_len, ct_pqc_len = struct.unpack("!BBHI", package[2:10])
    if ver != VERSION:
        raise ValueError(f"Versi protokol tidak didukung: {ver}")

    suite = get_suite_by_id(suite_id)

    offset = 10
    ct_classic = package[offset : offset + ct_classic_len]
    offset += ct_classic_len
    ct_pqc = package[offset : offset + ct_pqc_len]
    offset += ct_pqc_len

    nonce = package[offset : offset + 12]
    offset += 12
    ciphertext_and_tag = package[offset:]

    shared_classic = b""
    shared_pqc = b""

    if suite.classic_alg:
        if "classic_priv" not in recipient_priv or not ct_classic:
            raise ValueError("Kunci privat atau ciphertext klasik tidak valid.")
        shared_classic = _decap_classic(
            suite.classic_alg, recipient_priv["classic_priv"], ct_classic
        )

    if suite.pqc_alg:
        if "pqc_priv" not in recipient_priv or not ct_pqc:
            raise ValueError("Kunci privat atau ciphertext PQC tidak valid.")
        with oqs.KeyEncapsulation(suite.pqc_alg, secret_key=bytes.fromhex(recipient_priv["pqc_priv"])) as kem:
            shared_pqc = kem.decap_secret(ct_pqc)

    session_key = _derive_session_key(
        shared_classic, shared_pqc, suite.name, recipient_id
    )
    plaintext = AESGCM(session_key).decrypt(nonce, ciphertext_and_tag, None)
    return plaintext, suite.name