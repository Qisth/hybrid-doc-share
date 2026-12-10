import json
import platform
import subprocess
import sys
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

import oqs
from app.crypto_engine import decrypt_payload, encrypt_payload, generate_keypair
from app.crypto_suites import SUITES


def pkg_version(dist_name: str) -> str:
    try:
        return version(dist_name)
    except PackageNotFoundError:
        return "tidak terinstal / tidak terdeteksi"


def collect_environment_info() -> dict:
    oqs_ver = getattr(oqs, "__version__", None) or pkg_version("liboqs-python")
    return {
        "python_version": sys.version.replace("\n", " "),
        "platform": platform.platform(),
        "processor": platform.processor() or "tidak terdeteksi",
        "cryptography_version": pkg_version("cryptography"),
        "liboqs_python_version": oqs_ver,
        "fastapi_version": pkg_version("fastapi"),
        "pandas_version": pkg_version("pandas"),
        "matplotlib_version": pkg_version("matplotlib"),
    }


def measure_suite_artifacts() -> list[dict]:
    sample_doc = b"Dokumen uji crypto-agility: rekap nilai & data penelitian."
    recipient_id = "eval_agility_user"
    results = []

    for suite_name, suite in SUITES.items():
        kp = generate_keypair(suite_name)
        pub_json_bytes = len(json.dumps(kp["public"]).encode("utf-8"))
        priv_json_bytes = len(json.dumps(kp["private"]).encode("utf-8"))

        pkg = encrypt_payload(
            sample_doc, kp["public"], recipient_id, suite_name=suite_name
        )
        overhead_bytes = len(pkg) - len(sample_doc)

        recovered, used_suite = decrypt_payload(pkg, kp["private"], recipient_id)
        assert recovered == sample_doc and used_suite == suite_name

        results.append({
            "suite_name": suite_name,
            "suite_id": f"{suite.suite_id:#04x}",
            "classic_alg": suite.classic_alg or "-",
            "pqc_alg": suite.pqc_alg or "-",
            "pub_json_bytes": pub_json_bytes,
            "priv_json_bytes": priv_json_bytes,
            "overhead_bytes": overhead_bytes,
        })
    return results


def measure_git_diff_stats(base_ref: str = "HEAD~1", target_ref: str = "HEAD") -> str:
    try:
        cmd = [
            "git",
            "diff",
            "--numstat",
            base_ref,
            target_ref,
            "--",
            "app/crypto_suites.py",
            "app/crypto_engine.py",
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
        return (
            f"Tidak ada diff antara {base_ref}..{target_ref} pada app/crypto_suites.py & "
            "app/crypto_engine.py (atau repo belum memiliki minimal 2 commit)."
        )
    except FileNotFoundError:
        return "Git tidak ditemukan di PATH."


def main() -> None:
    env_info = collect_environment_info()
    suite_rows = measure_suite_artifacts()

    base_ref = sys.argv[1] if len(sys.argv) > 1 else "HEAD~1"
    target_ref = sys.argv[2] if len(sys.argv) > 2 else "HEAD"
    diff_out = measure_git_diff_stats(base_ref, target_ref)

    lines = ["=== 1. Lingkungan & Versi Library ==="]
    for k, v in env_info.items():
        lines.append(f"- {k}: {v}")

    lines.append("\n=== 2. Ukuran Artefak per Suite ===")
    for r in suite_rows:
        lines.append(
            f"- {r['suite_name']:26s} (ID {r['suite_id']}, "
            f"classic={r['classic_alg']}, pqc={r['pqc_alg']}): "
            f"PubJSON={r['pub_json_bytes']} B | PrivJSON={r['priv_json_bytes']} B | "
            f"Overhead={r['overhead_bytes']} B"
        )

    lines.append(f"\n=== 3. Perubahan Kode Terukur (git diff --numstat {base_ref}..{target_ref}) ===")
    lines.append(diff_out)

    lines.append("\n=== 4. Catatan Keterbatasan Implementasi ===")
    lines.append(
        "- Pustaka liboqs bersifat eksperimental untuk lingkungan produksi; "
        "hasil benchmark bergantung pada spesifikasi mesin uji dan versi pustaka."
    )

    report = "\n".join(lines)
    out_file = Path("env_and_agility_report.txt")
    out_file.write_text(report, encoding="utf-8")
    print(report)
    print(f"\nLaporan tersimpan ke {out_file.resolve()}")


if __name__ == "__main__":
    main()