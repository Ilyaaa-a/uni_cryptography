#!/usr/bin/env python3
"""
Лабораторная работа №5 — Электронная подпись RSA с хэшированием.

Собственная реализация (без криптобиблиотек):
  • генерация простых чисел (тест Миллера–Рабина) и ключей RSA;
  • RSASP1 / RSAVP1 (RSA-примитивы, подпись через КТО);
  • EMSA-PSS (кодирование/проверка) и MGF1 — по RFC 8017;
  • сохранение ключей в PEM (PKCS#1, ASN.1 DER-кодировщик написан вручную).

Из стандартной библиотеки Python: hashlib.sha256 (выбранная хэш-функция),
secrets (CSPRNG ОС), base64, hmac.compare_digest.

Если установлена библиотека `cryptography`, demo дополнительно сверяет
реализацию с ней (её verify принимает наши подписи, наш verify — её).

Использование:
    python lr5_rsa_signature.py keygen --out-dir keys_lr5 [--bits 3072]
    python lr5_rsa_signature.py sign   --priv keys_lr5/private.pem --in msg.txt [--sig msg.txt.sig]
    python lr5_rsa_signature.py verify --pub  keys_lr5/public.pem  --in msg.txt [--sig msg.txt.sig]
    python lr5_rsa_signature.py demo
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import os
import secrets
import sys
import time
from dataclasses import dataclass
from pathlib import Path

# ──────────────────────────── Параметры ────────────────────────────
RSA_BITS_DEFAULT = 3072
RSA_BITS_MIN = 2048
E = 65537
MR_ROUNDS = 64                       # раундов Миллера–Рабина: ошибка ≤ 4^-64

HASH = hashlib.sha256                # выбранная хэш-функция
H_LEN = HASH().digest_size           # 32 байта
S_LEN = H_LEN                        # длина соли PSS = длине дайджеста


# ──────────────────────────── Ключи ────────────────────────────
@dataclass(frozen=True)
class PublicKey:
    n: int
    e: int

    @property
    def bits(self) -> int:
        return self.n.bit_length()


@dataclass(frozen=True)
class PrivateKey:
    n: int
    e: int
    d: int
    p: int
    q: int
    dp: int      # d mod (p-1)
    dq: int      # d mod (q-1)
    qinv: int    # q^-1 mod p

    def public_key(self) -> PublicKey:
        return PublicKey(self.n, self.e)


# ──────────────────────────── Простые числа ────────────────────────────
_SMALL_PRIMES = [p for p in range(3, 2000)
                 if all(p % d for d in range(2, int(p ** 0.5) + 1))]


def is_probable_prime(n: int, rounds: int = MR_ROUNDS) -> bool:
    """Тест Миллера–Рабина со случайными основаниями из CSPRNG."""
    if n < 2:
        return False
    for sp in [2, *_SMALL_PRIMES]:          # быстрое отсеивание делением
        if n % sp == 0:
            return n == sp
    # n - 1 = 2^r * d, d нечётно
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2     # a ∈ [2, n-2]
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False                     # a — свидетель составности
    return True


def generate_prime(bits: int) -> int:
    """Случайное простое ровно `bits` бит, старшие 2 бита = 1 (чтобы p*q имело 2*bits бит)."""
    while True:
        cand = secrets.randbits(bits)
        cand |= (0b11 << (bits - 2)) | 1     # два старших бита + нечётность
        if (cand - 1) % E == 0:              # нужно gcd(e, p-1) = 1, e простое
            continue
        if is_probable_prime(cand):
            return cand


def _lcm(a: int, b: int) -> int:
    from math import gcd
    return a // gcd(a, b) * b


def generate_keypair(bits: int = RSA_BITS_DEFAULT) -> PrivateKey:
    if bits < RSA_BITS_MIN or bits % 2:
        raise ValueError(f"Размер ключа — чётное число бит, не менее {RSA_BITS_MIN}")
    half = bits // 2
    while True:
        p = generate_prime(half)
        q = generate_prime(half)
        # p и q не должны быть близки (иначе работает факторизация Ферма)
        if abs(p - q).bit_length() <= half - 100:
            continue
        n = p * q
        if n.bit_length() != bits:
            continue
        lam = _lcm(p - 1, q - 1)             # функция Кармайкла λ(n)
        d = pow(E, -1, lam)                  # d = e^-1 mod λ(n)
        if d.bit_length() <= bits // 2:      # защита от атаки Винера (маленький d)
            continue
        if p < q:                            # для CRT удобно p > q
            p, q = q, p
        return PrivateKey(n=n, e=E, d=d, p=p, q=q,
                          dp=d % (p - 1), dq=d % (q - 1), qinv=pow(q, -1, p))


# ──────────────────────────── Преобразования RFC 8017 ────────────────────────────
def i2osp(x: int, length: int) -> bytes:
    """Integer → Octet String (big-endian фиксированной длины)."""
    if x >= 256 ** length:
        raise ValueError("integer too large")
    return x.to_bytes(length, "big")


def os2ip(b: bytes) -> int:
    """Octet String → Integer."""
    return int.from_bytes(b, "big")


def rsasp1(key: PrivateKey, m: int) -> int:
    """Примитив подписи s = m^d mod n, через Китайскую теорему об остатках (≈4× быстрее)."""
    if not 0 <= m < key.n:
        raise ValueError("message representative out of range")
    s1 = pow(m, key.dp, key.p)
    s2 = pow(m, key.dq, key.q)
    h = (key.qinv * (s1 - s2)) % key.p
    s = s2 + key.q * h
    # Защита от fault-атаки на CRT (Bellcore): проверяем результат открытым ключом
    if pow(s, key.e, key.n) != m:
        raise RuntimeError("RSA-CRT fault detected")
    return s


def rsavp1(key: PublicKey, s: int) -> int:
    """Примитив проверки m = s^e mod n."""
    if not 0 <= s < key.n:
        raise ValueError("signature representative out of range")
    return pow(s, key.e, key.n)


def mgf1(seed: bytes, length: int) -> bytes:
    """MGF1: T = Hash(seed‖C0) ‖ Hash(seed‖C1) ‖ … , обрезать до length."""
    out = bytearray()
    counter = 0
    while len(out) < length:
        out += HASH(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return bytes(out[:length])


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def emsa_pss_encode(m_hash: bytes, em_bits: int, salt: bytes | None = None) -> bytes:
    """EMSA-PSS-ENCODE (RFC 8017 §9.1.1). На вход — уже вычисленный хэш сообщения."""
    em_len = (em_bits + 7) // 8
    if len(m_hash) != H_LEN:
        raise ValueError("bad hash length")
    if em_len < H_LEN + S_LEN + 2:
        raise ValueError("encoding error: modulus too small")

    salt = secrets.token_bytes(S_LEN) if salt is None else salt     # случайная соль
    m_prime = b"\x00" * 8 + m_hash + salt                            # M' = 0x00*8 ‖ mHash ‖ salt
    h = HASH(m_prime).digest()                                       # H = Hash(M')

    ps = b"\x00" * (em_len - S_LEN - H_LEN - 2)
    db = ps + b"\x01" + salt                                         # DB = PS ‖ 0x01 ‖ salt
    masked_db = bytearray(_xor(db, mgf1(h, em_len - H_LEN - 1)))    # maskedDB = DB ⊕ MGF(H)

    zero_bits = 8 * em_len - em_bits                                 # старшие лишние биты → 0
    masked_db[0] &= 0xFF >> zero_bits

    return bytes(masked_db) + h + b"\xbc"                            # EM = maskedDB ‖ H ‖ 0xbc


def emsa_pss_verify(m_hash: bytes, em: bytes, em_bits: int) -> bool:
    """EMSA-PSS-VERIFY (RFC 8017 §9.1.2). True = consistent."""
    em_len = (em_bits + 7) // 8
    if len(em) != em_len or em_len < H_LEN + S_LEN + 2:
        return False
    if em[-1] != 0xBC:
        return False

    masked_db, h = em[:em_len - H_LEN - 1], em[em_len - H_LEN - 1:-1]
    zero_bits = 8 * em_len - em_bits
    if masked_db[0] & (0xFF << (8 - zero_bits)) & 0xFF:
        return False

    db = bytearray(_xor(masked_db, mgf1(h, em_len - H_LEN - 1)))
    db[0] &= 0xFF >> zero_bits

    ps_len = em_len - H_LEN - S_LEN - 2
    if any(db[:ps_len]) or db[ps_len] != 0x01:
        return False

    salt = bytes(db[-S_LEN:])
    h_prime = HASH(b"\x00" * 8 + m_hash + salt).digest()
    return hmac.compare_digest(h, h_prime)        # сравнение за постоянное время


# ──────────────────────────── Подпись / проверка ────────────────────────────
def compute_hash(message: bytes) -> bytes:
    """Шаг 1: хэш сообщения (SHA-256)."""
    return HASH(message).digest()


def sign(message: bytes, private_key: PrivateKey) -> bytes:
    """RSASSA-PSS-SIGN: хэш → PSS-кодирование → s = EM^d mod n."""
    mod_bits = private_key.n.bit_length()
    k = (mod_bits + 7) // 8                       # длина подписи в байтах
    m_hash = compute_hash(message)                # 1. хэш сообщения
    em = emsa_pss_encode(m_hash, mod_bits - 1)    # 2. кодирование хэша
    m = os2ip(em)
    s = rsasp1(private_key, m)                    # 3. подпись хэша закрытым ключом
    return i2osp(s, k)


def verify(message: bytes, signature: bytes, public_key: PublicKey) -> bool:
    """RSASSA-PSS-VERIFY: s^e mod n → EM → проверка PSS с пересчитанным хэшем."""
    mod_bits = public_key.n.bit_length()
    k = (mod_bits + 7) // 8
    if len(signature) != k:
        return False
    s = os2ip(signature)
    try:
        m = rsavp1(public_key, s)
    except ValueError:
        return False
    em_len = (mod_bits - 1 + 7) // 8
    try:
        em = i2osp(m, em_len)
    except ValueError:
        return False
    return emsa_pss_verify(compute_hash(message), em, mod_bits - 1)


# ──────────────────────────── ASN.1 DER + PEM (PKCS#1) ────────────────────────────
def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _der_int(x: int) -> bytes:
    b = x.to_bytes(max(1, (x.bit_length() + 7) // 8), "big")
    if b[0] & 0x80:                       # положительное число: старший бит не должен быть 1
        b = b"\x00" + b
    return b"\x02" + _der_len(len(b)) + b


def _der_seq(items: list[int]) -> bytes:
    body = b"".join(_der_int(i) for i in items)
    return b"\x30" + _der_len(len(body)) + body


def _der_parse_seq_of_ints(data: bytes) -> list[int]:
    def read_len(buf: bytes, pos: int) -> tuple[int, int]:
        first = buf[pos]
        pos += 1
        if first < 0x80:
            return first, pos
        nb = first & 0x7F
        return int.from_bytes(buf[pos:pos + nb], "big"), pos + nb

    if data[0] != 0x30:
        raise ValueError("ожидается SEQUENCE")
    length, pos = read_len(data, 1)
    end = pos + length
    ints = []
    while pos < end:
        if data[pos] != 0x02:
            raise ValueError("ожидается INTEGER")
        ln, pos = read_len(data, pos + 1)
        ints.append(int.from_bytes(data[pos:pos + ln], "big"))
        pos += ln
    return ints


def _pem(label: str, der: bytes) -> bytes:
    b64 = base64.b64encode(der).decode()
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return (f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----\n").encode()


def _unpem(data: bytes, label: str) -> bytes:
    text = data.decode()
    begin, end = f"-----BEGIN {label}-----", f"-----END {label}-----"
    if begin not in text:
        raise ValueError(f"нет блока {label}")
    body = text.split(begin)[1].split(end)[0]
    return base64.b64decode("".join(body.split()))


def save_keys(key: PrivateKey, out_dir: Path) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    pub_path, priv_path = out_dir / "public.pem", out_dir / "private.pem"
    # RSAPublicKey ::= SEQUENCE { n, e }
    pub_path.write_bytes(_pem("RSA PUBLIC KEY", _der_seq([key.n, key.e])))
    # RSAPrivateKey ::= SEQUENCE { version, n, e, d, p, q, dp, dq, qinv }
    der = _der_seq([0, key.n, key.e, key.d, key.p, key.q, key.dp, key.dq, key.qinv])
    fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)   # только владелец
    with os.fdopen(fd, "wb") as f:
        f.write(_pem("RSA PRIVATE KEY", der))
    return pub_path, priv_path


def load_public_key(path: Path) -> PublicKey:
    n, e = _der_parse_seq_of_ints(_unpem(path.read_bytes(), "RSA PUBLIC KEY"))
    if n.bit_length() < RSA_BITS_MIN:
        raise ValueError(f"ключ слишком короткий: {n.bit_length()} бит")
    return PublicKey(n, e)


def load_private_key(path: Path) -> PrivateKey:
    v, n, e, d, p, q, dp, dq, qinv = _der_parse_seq_of_ints(_unpem(path.read_bytes(), "RSA PRIVATE KEY"))
    if v != 0 or p * q != n:
        raise ValueError("повреждённый закрытый ключ")
    return PrivateKey(n, e, d, p, q, dp, dq, qinv)


# ──────────────────────────── Демонстрация ────────────────────────────
def run_demo(work_dir: Path) -> int:
    print("=" * 74)
    t0 = time.perf_counter()
    key = generate_keypair(RSA_BITS_DEFAULT)
    pub_path, priv_path = save_keys(key, work_dir / "keys")
    t_gen = time.perf_counter() - t0
    other = generate_keypair(RSA_BITS_MIN)

    private_key = load_private_key(priv_path)        # работаем с ключами, прочитанными из PEM
    public_key = load_public_key(pub_path)

    print(f"RSA-{public_key.bits} (собственная генерация, {t_gen:.1f} с), e = {public_key.e}")
    print(f"Хэш SHA-256 ({H_LEN * 8} бит), схема PSS: MGF1-SHA-256, соль {S_LEN} байт")
    print(f"Ключи: {pub_path}, {priv_path}")
    print("=" * 74)

    message = "Перевести 1000 рублей на счёт Иванова И.И.".encode("utf-8")
    tampered = "Перевести 9000 рублей на счёт Иванова И.И.".encode("utf-8")   # изменён 1 символ

    signature = sign(message, private_key)
    (work_dir / "signature.bin").write_bytes(signature)

    print(f"\nСообщение:            {message.decode()}")
    print(f"SHA-256:              {compute_hash(message).hex()}")
    print(f"Подпись (начало):     {signature.hex()[:64]}…")
    print(f"Размер подписи:       {len(signature)} байт ({len(signature) * 8} бит)")
    print(f"\nИзменённое сообщение: {tampered.decode()}")
    print(f"SHA-256:              {compute_hash(tampered).hex()}")

    sig2 = sign(message, private_key)
    bad_sig = bytearray(signature)
    bad_sig[-1] ^= 0x01

    results = [
        ("1. Исходное сообщение", verify(message, signature, public_key), True),
        ("2. Изменён 1 символ сообщения", verify(tampered, signature, public_key), False),
        ("3. Изменён 1 бит подписи", verify(message, bytes(bad_sig), public_key), False),
        ("4. Чужой открытый ключ", verify(message, signature, other.public_key()), False),
        ("5. Повторная подпись верна", verify(message, sig2, public_key), True),
        ("6. Две подписи различаются (соль PSS)", signature != sig2, True),
    ]
    results += _cross_check(priv_path, pub_path, message, signature, public_key)

    print(f"\n{'Проверка':<46}{'Результат':<11}{'Ожидалось':<11}OK")
    print("-" * 74)
    for name, got, exp in results:
        print(f"{name:<46}{str(got):<11}{str(exp):<11}{'PASS' if got == exp else 'FAIL'}")
    ok = all(got == exp for _, got, exp in results)
    print("\nИТОГ:", "ВСЕ ПРОВЕРКИ ПРОЙДЕНЫ" if ok else "ЕСТЬ ОШИБКИ")
    return 0 if ok else 1


def _cross_check(priv_path: Path, pub_path: Path, message: bytes,
                 signature: bytes, public_key: PublicKey) -> list:
    """Сверка с эталонной реализацией (OpenSSL через `cryptography`), если она установлена."""
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding
    except ImportError:
        print("\n[cross-check] библиотека cryptography не установлена — сверка пропущена")
        return []

    lib_pub = serialization.load_pem_public_key(pub_path.read_bytes())
    lib_priv = serialization.load_pem_private_key(priv_path.read_bytes(), password=None)
    pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=S_LEN)

    try:
        lib_pub.verify(signature, message, pss, hashes.SHA256())
        lib_accepts_ours = True
    except InvalidSignature:
        lib_accepts_ours = False

    lib_sig = lib_priv.sign(message, pss, hashes.SHA256())
    return [
        ("7. OpenSSL читает наши PEM-ключи", lib_pub.public_numbers().n == public_key.n, True),
        ("8. OpenSSL принимает нашу подпись", lib_accepts_ours, True),
        ("9. Наш verify принимает подпись OpenSSL", verify(message, lib_sig, public_key), True),
    ]


# ──────────────────────────── CLI ────────────────────────────
def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="ЭП RSA-PSS + SHA-256 (собственная реализация)")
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
            pub, priv = save_keys(generate_keypair(a.bits), a.out_dir)
            print(f"Открытый ключ: {pub}\nЗакрытый ключ: {priv} (права 0600)")
        elif a.cmd == "sign":
            sig_path = a.sig or a.inp.with_name(a.inp.name + ".sig")
            signature = sign(a.inp.read_bytes(), load_private_key(a.priv))
            sig_path.write_bytes(signature)
            print(f"Подпись: {sig_path} ({len(signature)} байт)")
        elif a.cmd == "verify":
            sig_path = a.sig or a.inp.with_name(a.inp.name + ".sig")
            ok = verify(a.inp.read_bytes(), sig_path.read_bytes(), load_public_key(a.pub))
            print("ПОДПИСЬ ВЕРНА" if ok else "ПОДПИСЬ НЕВЕРНА")
            return 0 if ok else 1
        elif a.cmd == "demo":
            return run_demo(a.work_dir)
    except (ValueError, FileNotFoundError) as e:
        print(f"ОШИБКА: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())