from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel

from app.crypto_engine import decrypt_payload, encrypt_payload, generate_keypair
from app.crypto_suites import DEFAULT_SUITE_NAME, SUITES
from app.storage import (
    list_encrypted_files,
    list_recipients,
    load_encrypted_file,
    load_private_key,
    load_public_key,
    save_encrypted_file,
    save_keypair,
)

app = FastAPI(title="Hybrid Post-Quantum Document Share Prototype")
STATIC_DIR = Path(__file__).resolve().parent.parent / "static"


class KeygenRequest(BaseModel):
    recipient_id: str
    suite_name: str = DEFAULT_SUITE_NAME


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/suites")
def get_suites() -> dict:
    return {
        "default": DEFAULT_SUITE_NAME,
        "suites": [
            {
                "name": s.name,
                "suite_id": s.suite_id,
                "classic_alg": s.classic_alg,
                "pqc_alg": s.pqc_alg,
            }
            for s in SUITES.values()
        ],
    }


@app.get("/api/state")
def get_state() -> dict:
    return {
        "recipients": list_recipients(),
        "files": list_encrypted_files(),
    }


@app.post("/api/keys/generate")
def api_generate_keys(req: KeygenRequest) -> dict:
    try:
        kp = generate_keypair(req.suite_name)
        rid = save_keypair(req.recipient_id, kp)
        return {
            "status": "ok",
            "recipient_id": rid,
            "suite_name": req.suite_name,
            "public_key_preview": {
                k: (v[:24] + "..." if isinstance(v, str) and len(v) > 24 else v)
                for k, v in kp["public"].items()
            },
        }
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/files/encrypt")
async def api_encrypt_file(
    recipient_id: str = Form(...),
    suite_name: str = Form(DEFAULT_SUITE_NAME),
    file: UploadFile = File(...),
) -> dict:
    try:
        pub_key = load_public_key(recipient_id)
        plaintext = await file.read()
        if not plaintext:
            raise ValueError("File kosong tidak dapat dienkripsi.")
        package = encrypt_payload(
            plaintext=plaintext,
            recipient_pub=pub_key,
            recipient_id=recipient_id,
            suite_name=suite_name,
        )
        meta = save_encrypted_file(
            package=package,
            original_filename=file.filename or "document.bin",
            recipient_id=recipient_id,
            mode=suite_name,
        )
        return {"status": "ok", "metadata": meta}
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/files/{doc_id}/decrypt")
def api_decrypt_file(doc_id: str) -> Response:
    try:
        package, meta = load_encrypted_file(doc_id)
        priv_key = load_private_key(meta["recipient_id"])
        plaintext, used_suite = decrypt_payload(
            package=package,
            recipient_priv=priv_key,
            recipient_id=meta["recipient_id"],
        )
        filename = meta["original_filename"]
        return Response(
            content=plaintext,
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "X-Decrypted-Suite": used_suite,
            },
        )
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=400,
            detail=f"Dekripsi gagal (kemungkinan data/header termodifikasi atau kunci tidak cocok): {exc}",
        ) from exc