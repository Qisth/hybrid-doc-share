import os
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.padding import PKCS7

from app.crypto_engine import decrypt_payload, encrypt_payload, generate_keypair
from app.storage import FILES_DIR, load_encrypted_file, save_encrypted_file


def test_bit_flip_rejection() -> None:
    """1. Paket hybrid yang dimodifikasi 1 bit harus ditolak oleh AES-256-GCM."""
    kp = generate_keypair("hybrid-x25519-mlkem768")
    rid = "dosen_uji"
    pkg = encrypt_payload(
        b"Nilai UAS: Mahasiswa A = 90",
        kp["public"],
        rid,
        suite_name="hybrid-x25519-mlkem768",
    )
    meta = save_encrypted_file(pkg, "nilai_uas.txt", rid, "hybrid-x25519-mlkem768")
    doc_id = meta["doc_id"]

    try:
        loaded_pkg, _ = load_encrypted_file(doc_id)
        tampered = bytearray(loaded_pkg)
        tampered[-1] ^= 0x01  # Ubah 1 bit pada tag/ciphertext terakhir
        try:
            decrypt_payload(bytes(tampered), kp["private"], rid)
            raise AssertionError("Bit-flip seharusnya ditolak!")
        except InvalidTag:
            print("[PASS][1. Bit-Flip] Paket .hpkg yang diubah 1 bit ditolak (InvalidTag).")
    finally:
        for ext in (".hpkg", ".meta.json"):
            p = FILES_DIR / f"{doc_id}{ext}"
            if p.exists():
                p.unlink()


def test_nonce_reuse_and_prevention() -> None:
    """2. Demonstrasi bahaya nonce reuse pada AES-GCM & pencegahan lewat nonce unik per file."""
    key = AESGCM.generate_key(bit_length=256)
    reused_nonce = b"\x01" * 12
    aesgcm = AESGCM(key)

    msg_a = b"STATUS_BERKAS=DISETUJUI_01"
    msg_b = b"STATUS_BERKAS=DITOLAK____02"

    ct_a = aesgcm.encrypt(reused_nonce, msg_a, None)
    ct_b = aesgcm.encrypt(reused_nonce, msg_b, None)

    # Jika nonce diulang dengan kunci sama, XOR ciphertext sama dengan XOR plaintext
    xor_ct = bytes(x ^ y for x, y in zip(ct_a[: len(msg_a)], ct_b[: len(msg_b)]))
    xor_pt = bytes(x ^ y for x, y in zip(msg_a, msg_b))
    assert xor_ct == xor_pt
    print(
        "[INFO][2. Nonce Reuse] Pengulangan nonce dengan kunci sama membocorkan "
        "relasi XOR plaintext (ct_a ^ ct_b == msg_a ^ msg_b)."
    )

    # Pada prototipe, setiap enkripsi membangkitkan nonce 12-byte acak baru (os.urandom(12))
    kp = generate_keypair("hybrid-x25519-mlkem768")
    pkg_1 = encrypt_payload(msg_a, kp["public"], "penerima_1", "hybrid-x25519-mlkem768")
    pkg_2 = encrypt_payload(msg_a, kp["public"], "penerima_1", "hybrid-x25519-mlkem768")
    assert pkg_1 != pkg_2
    print("[PASS][2. Pencegahan] Enkripsi berulang menghasilkan paket berbeda dengan nonce baru.")


def test_replay_behavior() -> None:
    """3. Uji replay: paket identik dikirim/diproses ulang ke folder penyimpanan."""
    kp = generate_keypair("hybrid-x25519-mlkem768")
    rid = "penerima_replay"
    pkg = encrypt_payload(
        b"Dokumen internal kampus: agenda rapat senat.",
        kp["public"],
        rid,
        suite_name="hybrid-x25519-mlkem768",
    )

    meta_1 = save_encrypted_file(pkg, "agenda.txt", rid, "hybrid-x25519-mlkem768")
    meta_2 = save_encrypted_file(pkg, "agenda.txt", rid, "hybrid-x25519-mlkem768")

    try:
        assert meta_1["doc_id"] != meta_2["doc_id"]
        raw_1, _ = load_encrypted_file(meta_1["doc_id"])
        raw_2, _ = load_encrypted_file(meta_2["doc_id"])
        assert raw_1 == raw_2

        plain_1, _ = decrypt_payload(raw_1, kp["private"], rid)
        plain_2, _ = decrypt_payload(raw_2, kp["private"], rid)
        assert plain_1 == plain_2
        print(
            "[INFO][3. Replay] Paket identik tersimpan sebagai dua entri terpisah "
            f"({meta_1['doc_id']} & {meta_2['doc_id']}) dan tetap dapat didekripsi; "
            "proteksi replay tingkat aplikasi memerlukan nonce/timestamp unik per transaksi."
        )
    finally:
        for m in (meta_1, meta_2):
            for ext in (".hpkg", ".meta.json"):
                p = FILES_DIR / f"{m['doc_id']}{ext}"
                if p.exists():
                    p.unlink()


def test_legacy_baseline_weaknesses() -> None:
    """4. Demonstrasi kelemahan baseline lama: RSA tanpa padding & AES-CBC tanpa autentikasi."""
    # RSA raw (m^e mod n) bersifat deterministik
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_nums = priv.private_numbers().public_numbers
    m_int = int.from_bytes(b"NILAI=A", "big")
    c1 = pow(m_int, pub_nums.e, pub_nums.n)
    c2 = pow(m_int, pub_nums.e, pub_nums.n)
    assert c1 == c2
    print("[INFO][4a. RSA Raw] Enkripsi RSA tanpa padding deterministik (c1 == c2).")

    # AES-CBC tanpa autentikasi tidak menolak manipulasi ciphertext
    key = os.urandom(32)
    iv = os.urandom(16)
    padder = PKCS7(128).padder()
    padded = padder.update(b"0123456789ABCDEFDATA_BLOK_2") + padder.finalize()
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    ct = bytearray(enc.update(padded) + enc.finalize())
    ct[0] ^= 0x01
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    out = dec.update(bytes(ct)) + dec.finalize()
    print(f"[INFO][4b. AES-CBC] Manipulasi ciphertext tidak ditolak; hasil dekripsi: {out!r}")


if __name__ == "__main__":
    test_bit_flip_rejection()
    test_nonce_reuse_and_prevention()
    test_replay_behavior()
    test_legacy_baseline_weaknesses()