import csv
import os
import statistics
import struct
import time
from pathlib import Path

import oqs
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ITERATIONS = 30
MLKEM_ALG = "ML-KEM-768"
HEADER_BYTES = 10  # MAGIC(2) + VER(1) + SUITE(1) + ct_classic_len(2) + ct_pqc_len(4)
NONCE_BYTES = 12
GCM_TAG_BYTES = 16


def fmt_mean_sd_ms(samples_sec: list[float]) -> str:
    ms = [x * 1000.0 for x in samples_sec]
    mean_v = statistics.mean(ms)
    sd_v = statistics.stdev(ms) if len(ms) > 1 else 0.0
    return f"{mean_v:.4f} ± {sd_v:.4f} ms"


def bench_kem_mode(mode: str) -> dict:
    keygen_t: list[float] = []
    encaps_t: list[float] = []
    decaps_t: list[float] = []

    pub_size = 0
    ct_size = 0

    for _ in range(ITERATIONS):
        # 1. Keygen
        t0 = time.perf_counter()
        x_priv = None
        x_pub_bytes = b""
        kem_pub_bytes = b""
        kem_priv_bytes = b""

        if mode in ("hybrid", "classic"):
            x_priv = x25519.X25519PrivateKey.generate()
            x_pub_bytes = x_priv.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )

        if mode in ("hybrid", "pqc"):
            with oqs.KeyEncapsulation(MLKEM_ALG) as kem:
                kem_pub_bytes = kem.generate_keypair()
                kem_priv_bytes = kem.export_secret_key()

        t1 = time.perf_counter()
        keygen_t.append(t1 - t0)

        pub_size = len(x_pub_bytes) + len(kem_pub_bytes)

        # 2. Encapsulate / Key Exchange + HKDF
        t2 = time.perf_counter()
        shared_x = b""
        shared_kem = b""
        ct_x = b""
        ct_kem = b""

        if mode in ("hybrid", "classic"):
            peer_x_pub = x25519.X25519PublicKey.from_public_bytes(x_pub_bytes)
            eph_x_priv = x25519.X25519PrivateKey.generate()
            ct_x = eph_x_priv.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
            shared_x = eph_x_priv.exchange(peer_x_pub)

        if mode in ("hybrid", "pqc"):
            with oqs.KeyEncapsulation(MLKEM_ALG) as kem:
                ct_kem, shared_kem = kem.encap_secret(kem_pub_bytes)

        _ = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=f"bench-kem|{mode}".encode("utf-8"),
        ).derive(shared_x + shared_kem)
        t3 = time.perf_counter()
        encaps_t.append(t3 - t2)

        ct_size = len(ct_x) + len(ct_kem)

        # 3. Decapsulate / Key Exchange + HKDF
        t4 = time.perf_counter()
        d_shared_x = b""
        d_shared_kem = b""

        if mode in ("hybrid", "classic"):
            assert x_priv is not None
            eph_x_pub = x25519.X25519PublicKey.from_public_bytes(ct_x)
            d_shared_x = x_priv.exchange(eph_x_pub)

        if mode in ("hybrid", "pqc"):
            with oqs.KeyEncapsulation(MLKEM_ALG, secret_key=kem_priv_bytes) as kem:
                d_shared_kem = kem.decap_secret(ct_kem)

        _ = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=f"bench-kem|{mode}".encode("utf-8"),
        ).derive(d_shared_x + d_shared_kem)
        t5 = time.perf_counter()
        decaps_t.append(t5 - t4)

    fixed_overhead = HEADER_BYTES + ct_size + NONCE_BYTES + GCM_TAG_BYTES
    return {
        "scheme": mode,
        "n": ITERATIONS,
        "keygen_ms": fmt_mean_sd_ms(keygen_t),
        "encaps_ms": fmt_mean_sd_ms(encaps_t),
        "decaps_ms": fmt_mean_sd_ms(decaps_t),
        "pubkey_bytes": pub_size,
        "kem_ct_bytes": ct_size,
        "header_bytes": HEADER_BYTES,
        "nonce_and_tag_bytes": NONCE_BYTES + GCM_TAG_BYTES,
        "total_fixed_overhead_bytes": fixed_overhead,
    }


def bench_rsa2048() -> dict:
    keygen_t: list[float] = []
    encaps_t: list[float] = []
    decaps_t: list[float] = []

    oaep = padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )

    pub_size = 0
    ct_size = 0

    for _ in range(ITERATIONS):
        t0 = time.perf_counter()
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pub = priv.public_key()
        t1 = time.perf_counter()
        keygen_t.append(t1 - t0)

        pub_der = pub.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        pub_size = len(pub_der)

        t2 = time.perf_counter()
        cek = os.urandom(32)
        enc_cek = pub.encrypt(cek, oaep)
        t3 = time.perf_counter()
        encaps_t.append(t3 - t2)
        ct_size = len(enc_cek)

        t4 = time.perf_counter()
        _ = priv.decrypt(enc_cek, oaep)
        t5 = time.perf_counter()
        decaps_t.append(t5 - t4)

    # Untuk pembanding RSA-2048 + AES-256-GCM tanpa header kustom: wrapped CEK (256 B) + nonce (12 B) + tag (16 B)
    fixed_overhead = ct_size + NONCE_BYTES + GCM_TAG_BYTES
    return {
        "scheme": "rsa-2048-oaep",
        "n": ITERATIONS,
        "keygen_ms": fmt_mean_sd_ms(keygen_t),
        "encaps_ms": fmt_mean_sd_ms(encaps_t),
        "decaps_ms": fmt_mean_sd_ms(decaps_t),
        "pubkey_bytes": pub_size,
        "kem_ct_bytes": ct_size,
        "header_bytes": 0,
        "nonce_and_tag_bytes": NONCE_BYTES + GCM_TAG_BYTES,
        "total_fixed_overhead_bytes": fixed_overhead,
    }


def main() -> None:
    rows = [
        bench_kem_mode("hybrid"),
        bench_kem_mode("classic"),
        bench_kem_mode("pqc"),
        bench_rsa2048(),
    ]

    out_csv = Path("kem_overhead_results.csv")
    with out_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    for r in rows:
        print(
            f"{r['scheme']:14s} | Keygen: {r['keygen_ms']} | "
            f"Encaps: {r['encaps_ms']} | Decaps: {r['decaps_ms']} | "
            f"PubKey: {r['pubkey_bytes']} B | CT: {r['kem_ct_bytes']} B | "
            f"Total Overhead: {r['total_fixed_overhead_bytes']} B"
        )
    print(f"\nTersimpan ke {out_csv.resolve()}")


if __name__ == "__main__":
    main()