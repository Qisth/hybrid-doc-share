from dataclasses import dataclass

CONTEXT_PREFIX = b"campus-doc-share-v2|HKDF-SHA256+AES-256-GCM"


@dataclass(frozen=True)
class CryptoSuite:
    suite_id: int
    name: str
    classic_alg: str | None  # "x25519", "x448", atau None
    pqc_alg: str | None      # "ML-KEM-768", "ML-KEM-1024", atau None


# Konfigurasi terpusat: menambah/mengganti algoritma cukup mendaftarkan suite di sini.
SUITES: dict[str, CryptoSuite] = {
    "hybrid-x25519-mlkem768": CryptoSuite(
        suite_id=0x01,
        name="hybrid-x25519-mlkem768",
        classic_alg="x25519",
        pqc_alg="ML-KEM-768",
    ),
    "classic-x25519": CryptoSuite(
        suite_id=0x02,
        name="classic-x25519",
        classic_alg="x25519",
        pqc_alg=None,
    ),
    "pqc-mlkem768": CryptoSuite(
        suite_id=0x03,
        name="pqc-mlkem768",
        classic_alg=None,
        pqc_alg="ML-KEM-768",
    ),
    # Contoh kandidat agility siap pakai (diaktifkan dengan mendaftarkan ke SUITES):
    "hybrid-x25519-mlkem1024": CryptoSuite(
        suite_id=0x04,
        name="hybrid-x25519-mlkem1024",
        classic_alg="x25519",
        pqc_alg="ML-KEM-1024",
    ),
    "hybrid-x448-mlkem768": CryptoSuite(
        suite_id=0x05,
        name="hybrid-x448-mlkem768",
        classic_alg="x448",
        pqc_alg="ML-KEM-768",
    ),
}

SUITE_BY_ID: dict[int, CryptoSuite] = {s.suite_id: s for s in SUITES.values()}
DEFAULT_SUITE_NAME = "hybrid-x25519-mlkem768"


def get_suite(suite_name: str) -> CryptoSuite:
    if suite_name not in SUITES:
        raise ValueError(f"Suite kriptografi tidak dikenal: {suite_name}")
    return SUITES[suite_name]


def get_suite_by_id(suite_id: int) -> CryptoSuite:
    if suite_id not in SUITE_BY_ID:
        raise ValueError(f"Suite ID tidak didukung oleh paket: {suite_id:#x}")
    return SUITE_BY_ID[suite_id]