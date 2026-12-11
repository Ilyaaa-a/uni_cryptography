#!/usr/bin/env python3
"""
Лабораторная работа №5 — Электронная подпись RSA с хэшированием.

Схема: SHA-256 → RSASSA-PSS (MGF1-SHA-256, соль = 32 байта), RSA-3072.
Криптопримитивы — библиотека `cryptography` (pip install cryptography).

Использование:
    python lr5_rsa_signature.py keygen --out-dir keys_lr5 [--bits 3072]
    python lr5_rsa_signature.py sign   --priv keys_lr5/private.pem --in msg.txt [--sig msg.txt.sig]
    python lr5_rsa_signature.py verify --pub  keys_lr5/public.pem  --in msg.txt [--sig msg.txt.sig]
    python lr5_rsa_signature.py demo           # демонстрация для защиты

Пароль закрытого ключа: getpass или переменная окружения LR5_KEY_PASSWORD.
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils

# ──────────────────────────── Параметры ────────────────────────────
RSA_BITS_DEFAULT = 3072
RSA_BITS_MIN = 2048
RSA_PUBLIC_EXPONENT = 65537
HASH_ALG = hashes.SHA256          # выбранная хэш-функция
SALT_LEN = HASH_ALG.digest_size   # длина соли PSS = длина дайджеста (32 байта)
PASSWORD_ENV = "LR5_KEY_PASSWORD"


# ──────────────────────────── Ключи ────────────────────────────
def generate_keys(out_dir: Path, password: bytes | None, bits: int = RSA_BITS_DEFAULT) -> tuple[Path, Path]:
    """Пара RSA → public.pem (SubjectPublicKeyInfo) и private.pem (PKCS#8, зашифрован паролем)."""
    if bits < RSA_BITS_MIN:
        raise ValueError(f"Ключ RSA должен быть не менее {RSA_BITS_MIN} бит")

    private_key = rsa.generate_private_key(public_exponent=RSA_PUBLIC_EXPONENT, key_size=bits)

    encryption = (serialization.BestAvailableEncryption(password) if password
                  else serialization.NoEncryption())
    priv_pem = private_key.private_bytes(serialization.Encoding.PEM,
                                         serialization.PrivateFormat.PKCS8, encryption)
    pub_pem = private_key.public_key().public_bytes(serialization.Encoding.PEM,
                                                    serialization.PublicFormat.SubjectPublicKeyInfo)

    out_dir.mkdir(parents=True, exist_ok=True)
    pub_path, priv_path = out_dir / "public.pem", out_dir / "private.pem"
    pub_path.write_bytes(pub_pem)
    fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)  # права 0600
    with os.fdopen(fd, "wb") as f:
        f.write(priv_pem)
    return pub_path, priv_path


def load_private_key(path: Path, password: bytes | None) -> rsa.RSAPrivateKey:
    key = serialization.load_pem_private_key(path.read_bytes(), password=password)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise TypeError("Это не RSA-ключ")
    return key


def load_public_key(path: Path) -> rsa.RSAPublicKey:
    key = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(key, rsa.RSAPublicKey):
        raise TypeError("Это не RSA-ключ")
    if key.key_size < RSA_BITS_MIN:
        raise ValueError(f"Ключ слишком короткий: {key.key_size} бит")
    return key


# ──────────────────────────── Хэш ────────────────────────────
def compute_hash(message: bytes) -> bytes:
    """Шаг 1 подписи: хэш сообщения выбранной функцией."""
    h = hashes.Hash(HASH_ALG())
    h.update(message)
    return h.finalize()


def _pss() -> padding.PSS:
    return padding.PSS(mgf=padding.MGF1(HASH_ALG()), salt_length=SALT_LEN)


# ──────────────────────────── Подпись / проверка ────────────────────────────
def sign(message: bytes, private_key: rsa.RSAPrivateKey) -> bytes:
    """Хэшируем сообщение и подписываем ДАЙДЖЕСТ закрытым ключом по схеме PSS."""
    digest = compute_hash(message)
    # Prehashed: библиотеке передаётся уже готовый хэш, повторно она его не считает
    return private_key.sign(digest, _pss(), utils.Prehashed(HASH_ALG()))


def verify(message: bytes, signature: bytes, public_key: rsa.RSAPublicKey) -> bool:
    """True — подпись верна для этого сообщения и этого ключа, иначе False."""
    digest = compute_hash(message)
    try:
        public_key.verify(signature, digest, _pss(), utils.Prehashed(HASH_ALG()))
        return True
    except InvalidSignature:
        return False


# ──────────────────────────── Демонстрация ────────────────────────────
def run_demo(work_dir: Path) -> int:
    password = b"lr5-demo-password"
    pub_path, priv_path = generate_keys(work_dir / "keys", password)
    private_key = load_private_key(priv_path, password)
    public_key = load_public_key(pub_path)

    _, other_priv = generate_keys(work_dir / "other_keys", None)
    other_public = load_private_key(other_priv, None).public_key()

    message = "Перевести 1000 рублей на счёт Иванова И.И.".encode("utf-8")
    tampered = "Перевести 9000 рублей на счёт Иванова И.И.".encode("utf-8")  # изменён 1 символ

    print("=" * 72)
    print(f"RSA-{public_key.key_size}, хэш {HASH_ALG.name.upper()} "
          f"({HASH_ALG.digest_size * 8} бит), схема PSS (MGF1-{HASH_ALG.name.upper()}, соль {SALT_LEN} Б)")
    print(f"Ключи: {pub_path}, {priv_path} (зашифрован паролем)")
    print("=" * 72)

    signature = sign(message, private_key)
    (work_dir / "signature.bin").write_bytes(signature)

    print(f"\nСообщение:          {message.decode()}")
    print(f"SHA-256 сообщения:  {compute_hash(message).hex()}")
    print(f"Подпись (начало):   {signature.hex()[:64]}…")
    print(f"Размер подписи:     {len(signature)} байт ({len(signature) * 8} бит) "
          f"= размер модуля {public_key.key_size // 8} байт")

    print(f"\nИзменённое:         {tampered.decode()}")
    print(f"SHA-256 изменённого:{compute_hash(tampered).hex()}")

    sig2 = sign(message, private_key)
    bad_sig = bytearray(signature)
    bad_sig[-1] ^= 0x01

    results = [
        ("1. Исходное сообщение", verify(message, signature, public_key), True),
        ("2. Изменён 1 символ сообщения", verify(tampered, signature, public_key), False),
        ("3. Изменён 1 бит подписи", verify(message, bytes(bad_sig), public_key), False),
        ("4. Чужой открытый ключ", verify(message, signature, other_public), False),
        ("5. Повторная подпись верна", verify(message, sig2, public_key), True),
        ("6. Две подписи различаются (соль PSS)", signature != sig2, True),
    ]

    print(f"\n{'Проверка':<42}{'Результат':<12}{'Ожидалось':<12}OK")
    print("-" * 72)
    for name, got, expected in results:
        print(f"{name:<42}{str(got):<12}{str(expected):<12}{'PASS' if got == expected else 'FAIL'}")

    ok = all(got == exp for _, got, exp in results)
    print("\nИТОГ:", "ВСЕ ПРОВЕРКИ ПРОЙДЕНЫ" if ok else "ЕСТЬ ОШИБКИ")
    return 0 if ok else 1


# ──────────────────────────── CLI ────────────────────────────
def _password(confirm: bool = False) -> bytes:
    env = os.environ.get(PASSWORD_ENV)
    if env:
        return env.encode()
    pw = getpass.getpass("Пароль закрытого ключа: ")
    if confirm and pw != getpass.getpass("Повторите пароль: "):
        raise ValueError("Пароли не совпадают")
    if not pw:
        raise ValueError("Пароль не может быть пустым")
    return pw.encode()


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="ЭП RSA-PSS + SHA-256")
    sub = p.add_subparsers(dest="cmd", required=True)

    k = sub.add_parser("keygen")
    k.add_argument("--out-dir", type=Path, default=Path("keys_lr5"))
    k.add_argument("--bits", type=int, default=RSA_BITS_DEFAULT)

    s = sub.add_parser("sign")
    s.add_argument("--priv", type=Path, required=True)
    s.add_argument("--in", dest="inp", type=Path, required=True)
    s.add_argument("--sig", type=Path)

    v = sub.add_parser("verify")
    v.add_argument("--pub", type=Path, required=True)
    v.add_argument("--in", dest="inp", type=Path, required=True)
    v.add_argument("--sig", type=Path)

    d = sub.add_parser("demo")
    d.add_argument("--work-dir", type=Path, default=Path("demo_lr5"))

    a = p.parse_args(argv)
    try:
        if a.cmd == "keygen":
            pub, priv = generate_keys(a.out_dir, _password(confirm=True), a.bits)
            print(f"Открытый ключ: {pub}\nЗакрытый ключ: {priv}")
        elif a.cmd == "sign":
            sig_path = a.sig or a.inp.with_name(a.inp.name + ".sig")
            signature = sign(a.inp.read_bytes(), load_private_key(a.priv, _password()))
            sig_path.write_bytes(signature)
            print(f"Подпись: {sig_path} ({len(signature)} байт)")
        elif a.cmd == "verify":
            sig_path = a.sig or a.inp.with_name(a.inp.name + ".sig")
            ok = verify(a.inp.read_bytes(), sig_path.read_bytes(), load_public_key(a.pub))
            print("ПОДПИСЬ ВЕРНА" if ok else "ПОДПИСЬ НЕВЕРНА")
            return 0 if ok else 1
        elif a.cmd == "demo":
            return run_demo(a.work_dir)
    except (ValueError, TypeError, FileNotFoundError) as e:
        print(f"ОШИБКА: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
