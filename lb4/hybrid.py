"""
ЛР4. Гибридное шифрование документа.

  * Асимметричная часть — RSA-OAEP, реализован вручную (rsa_manual.py).
  * Симметричная часть — AES-256-GCM из библиотеки cryptography.

Команды:
  python3 hybrid.py genkeys  --dir keys
  python3 hybrid.py encrypt  --pub keys/public_key.json  --in document.pdf --out package.zip
  python3 hybrid.py decrypt  --priv keys/private_key.json --in package.zip --out-dir restored
"""

import argparse
import base64
import getpass
import hashlib
import json
import os
import secrets
import sys
import zipfile
from datetime import datetime, timezone

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import rsa_manual as rsa

FORMAT_VERSION = 1
AES_KEY_BYTES = 32     # 256 бит
NONCE_BYTES = 12       # 96 бит
TAG_BYTES = 16         # 128 бит (AESGCM всегда дописывает тег 16 байт в конец шифротекста)


class HybridError(Exception):
    """Понятная пользователю ошибка."""


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def unb64(text: str) -> bytes:
    return base64.b64decode(text)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ==========================================================================
# 1. Ключи получателя
# ==========================================================================

def _key_from_password(password: str, salt: bytes) -> bytes:
    """Ключ AES-256 из пароля через scrypt (медленная функция — мешает перебору паролей)."""
    return hashlib.scrypt(password.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)


def save_public_key(public: dict, path: str) -> None:
    data = {
        "type": "RSA public key (manual implementation)",
        "bits": public["n"].bit_length(),
        "n": format(public["n"], "x"),
        "e": public["e"],
        "fingerprint_sha256": rsa.fingerprint(public),
    }
    with open(path, "w") as f:
        json.dump(data, f, indent=2)


def load_public_key(path: str) -> dict:
    try:
        with open(path) as f:
            data = json.load(f)
        return {"n": int(data["n"], 16), "e": int(data["e"])}
    except (OSError, KeyError, ValueError) as e:
        raise HybridError(f"не удалось прочитать открытый ключ {path}: {e}")


def save_private_key(private: dict, path: str, password: str) -> None:
    """Закрытый ключ хранится зашифрованным: AES-256-GCM на ключе из пароля."""
    plain = json.dumps({k: format(v, "x") for k, v in private.items()}).encode()
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(NONCE_BYTES)
    ct = AESGCM(_key_from_password(password, salt)).encrypt(nonce, plain, b"private-key")
    data = {
        "type": "RSA private key (manual implementation), encrypted with password",
        "kdf": "scrypt(N=16384, r=8, p=1)",
        "cipher": "AES-256-GCM",
        "salt": b64(salt),
        "nonce": b64(nonce),
        "ciphertext": b64(ct),
    }
    with open(path, "w") as f:
        json.dump(data, f, indent=2)
    os.chmod(path, 0o600)   # читать может только владелец файла


def load_private_key(path: str, password: str) -> dict:
    try:
        with open(path) as f:
            data = json.load(f)
        key = _key_from_password(password, unb64(data["salt"]))
        plain = AESGCM(key).decrypt(unb64(data["nonce"]), unb64(data["ciphertext"]), b"private-key")
    except InvalidTag:
        raise HybridError("неверный пароль к закрытому ключу")
    except (OSError, KeyError, ValueError) as e:
        raise HybridError(f"не удалось прочитать закрытый ключ {path}: {e}")
    return {k: int(v, 16) for k, v in json.loads(plain).items()}


def cmd_genkeys(key_dir: str, bits: int, password: str) -> None:
    os.makedirs(key_dir, exist_ok=True)
    print(f"[1/3] Генерация пары RSA-{bits} (вручную: Миллер–Рабин, Евклид)...")
    public, private = rsa.generate_keypair(bits)
    pub_path = os.path.join(key_dir, "public_key.json")
    priv_path = os.path.join(key_dir, "private_key.json")
    print(f"[2/3] Открытый ключ  → {pub_path}")
    save_public_key(public, pub_path)
    print(f"[3/3] Закрытый ключ  → {priv_path} (зашифрован паролем, права 600)")
    save_private_key(private, priv_path, password)
    print(f"Отпечаток открытого ключа (SHA-256): {rsa.fingerprint(public)}")


# ==========================================================================
# 2. Отправка документа
# ==========================================================================

def _aad(metadata: dict) -> bytes:
    """Метаданные идут в GCM как «дополнительные данные»: они не шифруются,
    но защищены тегом — подменить имя файла или nonce незаметно нельзя."""
    return json.dumps(metadata, sort_keys=True, separators=(",", ":")).encode()


def encrypt_document(document: bytes, filename: str, public: dict):
    """Возвращает (metadata, encrypted_key, ciphertext). Сеансовый ключ наружу не выходит."""
    session_key = secrets.token_bytes(AES_KEY_BYTES)      # новый для каждой операции
    nonce = secrets.token_bytes(NONCE_BYTES)              # новый для каждой операции

    metadata = {
        "format_version": FORMAT_VERSION,
        "symmetric_algorithm": "AES-256-GCM",
        "gcm_nonce_hex": nonce.hex(),
        "gcm_tag_bits": TAG_BYTES * 8,
        "asymmetric_algorithm": "RSA-OAEP (manual)",
        "rsa_bits": public["n"].bit_length(),
        "oaep_hash": "SHA-256",
        "oaep_mgf": "MGF1-SHA-256",
        "original_filename": os.path.basename(filename),
        "original_size": len(document),
        "recipient_key_fingerprint_sha256": rsa.fingerprint(public),
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }

    ciphertext = AESGCM(session_key).encrypt(nonce, document, _aad(metadata))  # шифротекст || тег
    encrypted_key = rsa.oaep_encrypt(session_key, public)                      # ключ под RSA
    return metadata, encrypted_key, ciphertext


def write_package(path: str, metadata: dict, encrypted_key: bytes, ciphertext: bytes) -> None:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("metadata.json", json.dumps(metadata, indent=2, ensure_ascii=False))
        z.writestr("encrypted_key.bin", encrypted_key)
        z.writestr("ciphertext.bin", ciphertext)


def cmd_encrypt(pub_path: str, in_path: str, out_path: str) -> None:
    public = load_public_key(pub_path)
    try:
        with open(in_path, "rb") as f:
            document = f.read()
    except OSError as e:
        raise HybridError(f"не удалось открыть документ: {e}")

    print(f"Документ:          {in_path} ({len(document)} байт)")
    print(f"SHA-256 документа: {sha256_hex(document)}")
    metadata, encrypted_key, ciphertext = encrypt_document(document, in_path, public)
    write_package(out_path, metadata, encrypted_key, ciphertext)
    print("[1] Сгенерирован случайный сеансовый ключ AES-256 и nonce 96 бит")
    print(f"    nonce = {metadata['gcm_nonce_hex']}")
    print(f"[2] Документ зашифрован AES-256-GCM → ciphertext.bin ({len(ciphertext)} байт, из них тег 16)")
    print(f"[3] Сеансовый ключ зашифрован RSA-OAEP → encrypted_key.bin ({len(encrypted_key)} байт)")
    print(f"[4] Пакет сохранён: {out_path}")
    print(f"    получатель (отпечаток ключа): {metadata['recipient_key_fingerprint_sha256']}")


# ==========================================================================
# 3. Получение документа
# ==========================================================================

def read_package(path: str):
    try:
        with zipfile.ZipFile(path) as z:
            metadata = json.loads(z.read("metadata.json"))
            encrypted_key = z.read("encrypted_key.bin")
            ciphertext = z.read("ciphertext.bin")
    except (OSError, KeyError, zipfile.BadZipFile, ValueError) as e:
        raise HybridError(f"пакет повреждён или неполный: {e}")
    return metadata, encrypted_key, ciphertext


def decrypt_document(metadata: dict, encrypted_key: bytes, ciphertext: bytes, private: dict) -> bytes:
    public = {"n": private["n"], "e": private["e"]}
    if metadata.get("recipient_key_fingerprint_sha256") != rsa.fingerprint(public):
        raise HybridError("пакет зашифрован для другого получателя: отпечаток открытого ключа "
                          "не совпадает с вашим закрытым ключом")
    try:
        session_key = rsa.oaep_decrypt(encrypted_key, private)
    except rsa.DecryptionError:
        raise HybridError("не удалось расшифровать сеансовый ключ: неверный закрытый ключ "
                          "или повреждён encrypted_key.bin")
    if len(session_key) != AES_KEY_BYTES:
        raise HybridError("сеансовый ключ имеет неверную длину")
    nonce = bytes.fromhex(metadata["gcm_nonce_hex"])
    try:
        return AESGCM(session_key).decrypt(nonce, ciphertext, _aad(metadata))
    except InvalidTag:
        raise HybridError("проверка тега GCM не прошла: шифротекст или метаданные изменены. "
                          "Документ НЕ сохранён")


def cmd_decrypt(priv_path: str, in_path: str, out_dir: str, password: str) -> None:
    private = load_private_key(priv_path, password)
    metadata, encrypted_key, ciphertext = read_package(in_path)
    print(f"Пакет: {in_path}")
    print("[1] Прочитаны metadata.json, encrypted_key.bin, ciphertext.bin")
    document = decrypt_document(metadata, encrypted_key, ciphertext, private)
    print("[2] Сеансовый ключ расшифрован закрытым ключом RSA")
    print("[3] Документ расшифрован AES-256-GCM, тег проверен — данные целы")
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, os.path.basename(metadata["original_filename"]))
    with open(out_path, "wb") as f:
        f.write(document)
    print(f"[4] Документ сохранён: {out_path} ({len(document)} байт)")
    print(f"    SHA-256: {sha256_hex(document)}")


# ==========================================================================
# CLI
# ==========================================================================

def _password(args, confirm: bool) -> str:
    if args.password is not None:
        return args.password
    pw = getpass.getpass("Пароль к закрытому ключу: ")
    if confirm and pw != getpass.getpass("Повторите пароль: "):
        raise HybridError("пароли не совпадают")
    if not pw:
        raise HybridError("пароль не может быть пустым")
    return pw


def main() -> int:
    ap = argparse.ArgumentParser(description="Гибридное шифрование: RSA-OAEP (вручную) + AES-256-GCM")
    sub = ap.add_subparsers(dest="cmd", required=True)

    g = sub.add_parser("genkeys", help="сгенерировать пару ключей получателя")
    g.add_argument("--dir", default="keys")
    g.add_argument("--bits", type=int, default=3072)
    g.add_argument("--password", help="пароль (если не указан — спросит)")

    e = sub.add_parser("encrypt", help="зашифровать документ (отправитель)")
    e.add_argument("--pub", required=True, help="открытый ключ получателя")
    e.add_argument("--in", dest="inp", required=True, help="документ")
    e.add_argument("--out", default="encrypted_package.zip")

    d = sub.add_parser("decrypt", help="расшифровать пакет (получатель)")
    d.add_argument("--priv", required=True, help="закрытый ключ получателя")
    d.add_argument("--in", dest="inp", required=True, help="пакет .zip")
    d.add_argument("--out-dir", default="restored")
    d.add_argument("--password", help="пароль (если не указан — спросит)")

    args = ap.parse_args()
    try:
        if args.cmd == "genkeys":
            cmd_genkeys(args.dir, args.bits, _password(args, confirm=True))
        elif args.cmd == "encrypt":
            cmd_encrypt(args.pub, args.inp, args.out)
        else:
            cmd_decrypt(args.priv, args.inp, args.out_dir, _password(args, confirm=False))
    except (HybridError, ValueError) as err:
        print(f"ОШИБКА: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
