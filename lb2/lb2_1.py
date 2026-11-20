"""
Блок: 16 бит (L и R по 8 бит). Раундов: 4. Ключ: 32 бита (8 hex-символов).
"""

ROUNDS = 4
BLOCK_BYTES = 2  # 16 бит


# ---------- Ключ и функция F ----------

def check_key(key_hex):
    """Ключ - строка из 8 hex-символов (32 бита). Возвращает 4 подключа по 8 бит."""
    if not isinstance(key_hex, str) or len(key_hex) != 8:
        raise ValueError("Ключ должен быть строкой из 8 шестнадцатеричных символов, например 'A1B2C3D4'.")
    try:
        key = bytes.fromhex(key_hex)
    except ValueError:
        raise ValueError("Ключ содержит недопустимые символы: разрешены только 0-9 и A-F.")
    return list(key)  # K1..K4 - просто 4 байта ключа


def rotl8(x, n):
    """Циклический сдвиг 8-битного числа влево на n бит."""
    return ((x << n) | (x >> (8 - n))) & 0xFF


def F(right, subkey):
    """Раундовая функция: XOR с подключом, циклический сдвиг на 3, сложение с подключом по модулю 256."""
    x = right ^ subkey
    x = rotl8(x, 3)
    return (x + subkey) & 0xFF


# ---------- Шифрование одного блока ----------

def encrypt_block(block, subkeys):
    """block - число 0..65535."""
    L, R = block >> 8, block & 0xFF
    for k in subkeys:                 # Li = R(i-1); Ri = L(i-1) XOR F(R(i-1), Ki)
        L, R = R, L ^ F(R, k)
    return (R << 8) | L               # финальная перестановка половин (swap)


def decrypt_block(block, subkeys):
    # Тот же алгоритм с подключами в обратном порядке (swap в конце шифрования это учитывает)
    return encrypt_block(block, subkeys[::-1])


# ---------- Дополнение (padding) ----------

def pad(data):
    """Добавляем N байт со значением N (N = 1 или 2). Если длина кратна 2 - добавляем целый блок."""
    n = BLOCK_BYTES - len(data) % BLOCK_BYTES
    return data + bytes([n]) * n


def unpad(data):
    n = data[-1] if data else 0
    if n not in (1, 2) or data[-n:] != bytes([n]) * n:
        raise ValueError("Неверное дополнение: данные повреждены или использован неверный ключ.")
    return data[:-n]


# ---------- Шифрование и расшифрование сообщений ----------

def encrypt(text, key_hex):
    """Текст (str) -> шифротекст в виде hex-строки."""
    if not isinstance(text, str) or text == "":
        raise ValueError("Текст должен быть непустой строкой.")
    subkeys = check_key(key_hex)
    data = pad(text.encode("utf-8"))
    out = b""
    for i in range(0, len(data), BLOCK_BYTES):
        block = int.from_bytes(data[i:i + 2], "big")
        out += encrypt_block(block, subkeys).to_bytes(2, "big")
    return out.hex().upper()


def decrypt(cipher_hex, key_hex):
    """hex-строка -> исходный текст."""
    subkeys = check_key(key_hex)
    try:
        data = bytes.fromhex(cipher_hex)
    except (ValueError, TypeError):
        raise ValueError("Шифротекст должен быть hex-строкой.")
    if len(data) == 0 or len(data) % BLOCK_BYTES != 0:
        raise ValueError("Длина шифротекста должна быть кратна 4 hex-символам (16 бит).")
    out = b""
    for i in range(0, len(data), BLOCK_BYTES):
        block = int.from_bytes(data[i:i + 2], "big")
        out += decrypt_block(block, subkeys).to_bytes(2, "big")
    try:
        return unpad(out).decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("Не удалось декодировать результат: неверный ключ или повреждённые данные.")


def encrypt_and_check(text, key_hex):
    """Шифрует, сразу расшифровывает и показывает проверку."""
    c = encrypt(text, key_hex)
    d = decrypt(c, key_hex)
    print(f"Исходный текст : {text!r}")
    print(f"Шифротекст     : {c}")
    print(f"Расшифровано   : {d!r}")
    print(f"Проверка D(E(m)) = m: {'OK' if d == text else 'ОШИБКА'}\n")
    return d == text


# ---------- Тесты ----------

def run_tests():
    print("=== ТЕСТЫ ===")
    key = "A1B2C3D4"
    ok = True
    ok &= encrypt_and_check("Hello", key)               # нечётная длина -> дополнение 1 байт
    ok &= encrypt_and_check("Test", key)                # чётная длина -> целый блок дополнения
    ok &= encrypt_and_check("Привет, мир!", key)        # кириллица (UTF-8)
    ok &= encrypt_and_check("A", "00000000")            # нулевой ключ
    # проверка блока напрямую
    sk = check_key(key)
    ok &= all(decrypt_block(encrypt_block(b, sk), sk) == b for b in range(65536))
    print("Все 65536 блоков: D(E(b)) = b ->", "OK" if ok else "ОШИБКА")

    print("\n=== ПРОВЕРКА ОШИБОК ===")
    for args in [("hi", "123"), ("hi", "ZZZZZZZZ"), ("", key)]:
        try:
            encrypt(*args)
        except ValueError as e:
            print(f"encrypt{args}: {e}")
    for args in [("ABC", key), ("XYZ1", key)]:
        try:
            decrypt(*args)
        except ValueError as e:
            print(f"decrypt{args}: {e}")
    return ok


# ---------- Лавинный эффект ----------

def diff_bits(a, b):
    return bin(a ^ b).count("1")


def avalanche():
    key_hex = "A1B2C3D4"
    key_int = int(key_hex, 16)
    block = 0x1234
    sk = check_key(key_hex)
    base = encrypt_block(block, sk)

    print("\n=== ЛАВИННЫЙ ЭФФЕКТ: изменение бита блока ===")
    print(f"Ключ: {key_hex}, исходный блок: {block:016b} ({block:04X}), шифроблок: {base:04X}")
    print("| Бит | Блок (изм.) | C исходный | C изменённый | Отличий из 16 |")
    print("|---|---|---|---|---|")
    total = 0
    for bit in range(16):
        b2 = block ^ (1 << bit)
        c2 = encrypt_block(b2, sk)
        d = diff_bits(base, c2)
        total += d
        print(f"| {bit} | {b2:016b} | {base:016b} | {c2:016b} | {d} |")
    print(f"Среднее: {total / 16:.2f} бит из 16\n")

    print("=== ЛАВИННЫЙ ЭФФЕКТ: изменение бита ключа ===")
    print(f"Блок: {block:04X}, ключ: {key_hex}")
    print("| Бит ключа | Ключ (изм.) | C исходный | C изменённый | Отличий из 16 |")
    print("|---|---|---|---|---|")
    total = 0
    positions = [0, 4, 8, 12, 16, 20, 24, 28, 31]
    for bit in positions:
        k2 = f"{key_int ^ (1 << bit):08X}"
        c2 = encrypt_block(block, check_key(k2))
        d = diff_bits(base, c2)
        total += d
        print(f"| {bit} | {k2} | {base:016b} | {c2:016b} | {d} |")
    print(f"Среднее: {total / len(positions):.2f} бит из 16")


if __name__ == "__main__":
    run_tests()
    avalanche()