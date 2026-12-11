"""
Ручная реализация RSA с дополнением OAEP (RFC 8017).

Всё асимметричное написано здесь самостоятельно:
  * проверка простоты Миллера–Рабина и генерация простых чисел;
  * расширенный алгоритм Евклида и обратный элемент по модулю;
  * быстрое возведение в степень по модулю (square-and-multiply);
  * генерация пары ключей RSA;
  * схема дополнения OAEP с маской MGF1 (RFC 8017, разделы 7.1 и B.2.1).

Из стандартной библиотеки Python берутся только:
  * secrets  — криптографически стойкий генератор случайных чисел ОС;
  * hashlib  — хеш-функция SHA-256 (нужна внутри OAEP).
"""

import hashlib
import secrets

# --------------------------------------------------------------------------
# 1. Арифметика
# --------------------------------------------------------------------------

def mod_pow(base: int, exp: int, mod: int) -> int:
    """base^exp mod mod методом «возведение в квадрат и умножение».

    Идём по битам показателя от младшего к старшему:
    бит = 1 → домножаем результат на текущую степень;
    каждый шаг → возводим степень в квадрат.
    """
    result = 1
    base %= mod
    while exp > 0:
        if exp & 1:
            result = (result * base) % mod
        base = (base * base) % mod
        exp >>= 1
    return result


def egcd(a: int, b: int):
    """Расширенный алгоритм Евклида: возвращает (g, x, y), где a*x + b*y = g = НОД(a, b)."""
    old_r, r = a, b
    old_x, x = 1, 0
    old_y, y = 0, 1
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_x, x = x, old_x - q * x
        old_y, y = y, old_y - q * y
    return old_r, old_x, old_y


def mod_inverse(a: int, m: int) -> int:
    """Обратный элемент: такое d, что a*d ≡ 1 (mod m)."""
    g, x, _ = egcd(a, m)
    if g != 1:
        raise ValueError("обратного элемента нет: числа не взаимно просты")
    return x % m


# --------------------------------------------------------------------------
# 2. Простые числа
# --------------------------------------------------------------------------

_SMALL_PRIMES = [p for p in range(3, 2000)
                 if all(p % d for d in range(2, int(p ** 0.5) + 1))]


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Тест Миллера–Рабина. Ошибка «составное назвали простым» ≤ 4^(-rounds)."""
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0:
        return False
    # быстрый отсев делением на маленькие простые
    for p in _SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False
    # n - 1 = 2^s * t, t нечётное
    s, t = 0, n - 1
    while t % 2 == 0:
        s += 1
        t //= 2
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2          # случайное a из [2, n-2]
        x = mod_pow(a, t, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = mod_pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False                          # a — свидетель составности
    return True


def generate_prime(bits: int) -> int:
    """Случайное простое ровно из bits бит."""
    while True:
        # два старших бита = 1, чтобы p*q имело ровно 2*bits бит; младший = 1 (нечётное)
        candidate = secrets.randbits(bits) | (0b11 << (bits - 2)) | 1
        if is_probable_prime(candidate):
            return candidate


# --------------------------------------------------------------------------
# 3. Генерация пары ключей
# --------------------------------------------------------------------------

E = 65537   # стандартная открытая экспонента


def generate_keypair(bits: int = 3072):
    """Возвращает (public, private) в виде словарей с целыми числами."""
    if bits < 2048:
        raise ValueError("размер ключа RSA должен быть не меньше 2048 бит")
    while True:
        p = generate_prime(bits // 2)
        q = generate_prime(bits // 2)
        if p == q:
            continue
        n = p * q
        if n.bit_length() != bits:
            continue
        phi = (p - 1) * (q - 1)                   # функция Эйлера
        if egcd(E, phi)[0] != 1:                  # e должно быть взаимно просто с phi
            continue
        d = mod_inverse(E, phi)                   # закрытая экспонента: e*d ≡ 1 (mod phi)
        public = {"n": n, "e": E}
        private = {"n": n, "e": E, "d": d, "p": p, "q": q}
        return public, private


def key_size_bytes(n: int) -> int:
    """k — длина модуля в байтах."""
    return (n.bit_length() + 7) // 8


# --------------------------------------------------------------------------
# 4. Преобразование байты ↔ число (I2OSP / OS2IP из RFC 8017)
# --------------------------------------------------------------------------

def i2osp(x: int, length: int) -> bytes:
    return x.to_bytes(length, "big")


def os2ip(b: bytes) -> int:
    return int.from_bytes(b, "big")


# --------------------------------------------------------------------------
# 5. «Голый» RSA
# --------------------------------------------------------------------------

def rsa_encrypt_int(m: int, public: dict) -> int:
    """c = m^e mod n"""
    if not 0 <= m < public["n"]:
        raise ValueError("сообщение вне диапазона")
    return mod_pow(m, public["e"], public["n"])


def rsa_decrypt_int(c: int, private: dict) -> int:
    """m = c^d mod n"""
    if not 0 <= c < private["n"]:
        raise ValueError("шифротекст вне диапазона")
    return mod_pow(c, private["d"], private["n"])


# --------------------------------------------------------------------------
# 6. OAEP (RFC 8017, раздел 7.1) с SHA-256 и MGF1-SHA-256
# --------------------------------------------------------------------------

HASH = hashlib.sha256
H_LEN = 32          # длина SHA-256 в байтах
LABEL = b""         # метка OAEP (пустая — по умолчанию)


def mgf1(seed: bytes, length: int) -> bytes:
    """Функция генерации маски MGF1: SHA-256(seed || счётчик), склеенные до нужной длины."""
    out = b""
    counter = 0
    while len(out) < length:
        out += HASH(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


class DecryptionError(Exception):
    """Не удалось расшифровать: неверный ключ или повреждённые данные."""


def oaep_encrypt(message: bytes, public: dict) -> bytes:
    """RSAES-OAEP-ENCRYPT."""
    k = key_size_bytes(public["n"])
    if len(message) > k - 2 * H_LEN - 2:
        raise ValueError("сообщение слишком длинное для OAEP")
    l_hash = HASH(LABEL).digest()
    ps = b"\x00" * (k - len(message) - 2 * H_LEN - 2)          # нули-заполнитель
    db = l_hash + ps + b"\x01" + message                          # блок данных
    seed = secrets.token_bytes(H_LEN)                             # случайное зерно
    masked_db = _xor(db, mgf1(seed, k - H_LEN - 1))
    masked_seed = _xor(seed, mgf1(masked_db, H_LEN))
    em = b"\x00" + masked_seed + masked_db                        # закодированное сообщение
    c = rsa_encrypt_int(os2ip(em), public)
    return i2osp(c, k)


def oaep_decrypt(ciphertext: bytes, private: dict) -> bytes:
    """RSAES-OAEP-DECRYPT. При любой ошибке — одно и то же исключение."""
    k = key_size_bytes(private["n"])
    if len(ciphertext) != k or k < 2 * H_LEN + 2:
        raise DecryptionError("ошибка расшифрования ключа")
    c = os2ip(ciphertext)
    if c >= private["n"]:
        raise DecryptionError("ошибка расшифрования ключа")
    em = i2osp(rsa_decrypt_int(c, private), k)
    l_hash = HASH(LABEL).digest()
    y, masked_seed, masked_db = em[0], em[1:1 + H_LEN], em[1 + H_LEN:]
    seed = _xor(masked_seed, mgf1(masked_db, H_LEN))
    db = _xor(masked_db, mgf1(seed, k - H_LEN - 1))
    l_hash2, rest = db[:H_LEN], db[H_LEN:]
    sep = rest.find(b"\x01")
    zeros_ok = sep >= 0 and rest[:sep] == b"\x00" * sep
    # проверки объединены, чтобы не подсказывать атакующему, какая из них не прошла
    if y != 0 or l_hash2 != l_hash or not zeros_ok:
        raise DecryptionError("ошибка расшифрования ключа")
    return rest[sep + 1:]


# --------------------------------------------------------------------------
# 7. Отпечаток открытого ключа
# --------------------------------------------------------------------------

def fingerprint(public: dict) -> str:
    """SHA-256 от n и e — короткий «паспорт» открытого ключа."""
    k = key_size_bytes(public["n"])
    data = i2osp(public["n"], k) + public["e"].to_bytes(4, "big")
    return HASH(data).hexdigest()
