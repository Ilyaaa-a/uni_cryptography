"""Учебная сеть Фейстеля (ЛР2). НЕ предназначена для защиты реальных данных.

Параметры:
  блок      16 бит = 2 байта (левая и правая половины по 8 бит)
  ключ      16 бит, вводится как 4 hex-цифры (например A5C3)
  раундов   8 (методичка требует не менее 4)

Раунд (формулы из лекции):
  L_i = R_(i-1)
  R_i = L_(i-1) XOR F(R_(i-1), K_i)
"""

ROUNDS = 8
BLOCK_BYTES = 2

# Контрольный пример для проверки логики (посчитан вручную в отчёте):
# блок 0x4869 ("Hi") с ключом 1A2B должен дать шифроблок 57B2
KNOWN_BLOCK, KNOWN_KEY, KNOWN_ANSWER = 0x4869, 0x1A2B, 0x57B2


# Вспомогательные функции

def rotate_left(value, shift, bits):
    # Циклический сдвиг влево числа длиной bits бит
    mask = (1 << bits) - 1
    return ((value << shift) | (value >> (bits - shift))) & mask


def count_diff_bits(a, b):
    # Сколько битов отличается у двух чисел (расстояние Хэмминга)
    return bin(a ^ b).count("1")


# Ключ и подключи

def parse_key(text, name="Key"):
    # Проверяет 4 hex-цифры и превращает их в число 0..65535
    text = text.strip()
    if len(text) != 4 or any(c not in "0123456789abcdefABCDEF" for c in text):
        raise ValueError(f"{name} must be exactly 4 hex digits (0-9, A-F), e.g. A5C3.")
    return int(text, 16)


def make_subkeys(key):
    # Подключ раунда i: 8 подряд идущих бит ключа. Ключ циклически сдвигается на 2*i бит, берётся старший байт.
    # За 8 раундов в подключи попадают все 16 бит ключа
    subkeys = []
    for i in range(1, ROUNDS + 1):
        shifted = rotate_left(key, 2 * i, 16)
        subkeys.append(shifted >> 8)
    return subkeys


def f(right, subkey):
    # Функция F: складываем половину с подключом (по модулю 256), затем циклический сдвиг влево на 1 бит
    return rotate_left((right + subkey) % 256, 1, 8)


# Один блок

def encrypt_block(block, subkeys):
    left, right = block >> 8, block & 0xFF
    for k in subkeys:
        left, right = right, left ^ f(right, k)
    return (left << 8) | right


def decrypt_block(block, subkeys):
    left, right = block >> 8, block & 0xFF
    for k in reversed(subkeys):  # подключи в обратном порядке
        left, right = right ^ f(left, k), left
    return (left << 8) | right


# Дополнение последнего блока (как в PKCS#7)

def pad(data):
    # добавляет n байтов со значением n, чтобы длина стала кратна блоку.
    # если длина уже кратна, добавляется целый блок.
    n = BLOCK_BYTES - len(data) % BLOCK_BYTES
    return data + bytes([n]) * n


def unpad(data):
    # читает последний байт n и убирает n байтов заполнителя
    n = data[-1]
    if n < 1 or n > BLOCK_BYTES or data[-n:] != bytes([n]) * n:
        raise ValueError("Invalid padding: wrong key or damaged ciphertext.")
    return data[:-n]


# Шифрование и РАСШИФРОВАНИЕ сообщения

def encrypt(text, key):
    # текст -> шифротекст (hex, блоки через пробел)
    if text == "":
        raise ValueError("Text must not be empty.")
    subkeys = make_subkeys(parse_key(key))
    data = pad(text.encode("utf-8"))
    blocks = []
    for i in range(0, len(data), BLOCK_BYTES):
        block = (data[i] << 8) | data[i + 1]
        blocks.append(f"{encrypt_block(block, subkeys):04X}")
    return " ".join(blocks)


def decrypt(cipher_hex, key):
    # шифротекст (hex) -> исходный текст
    subkeys = make_subkeys(parse_key(key))
    cipher_hex = cipher_hex.replace(" ", "")
    if cipher_hex == "" or any(c not in "0123456789abcdefABCDEF" for c in cipher_hex):
        raise ValueError("Ciphertext must contain only hex digits (0-9, A-F).")
    if len(cipher_hex) % 4 != 0:
        raise ValueError("Ciphertext length must be a multiple of 4 hex digits (one block).")
    data = b""
    for i in range(0, len(cipher_hex), 4):
        block = decrypt_block(int(cipher_hex[i:i + 4], 16), subkeys)
        data += bytes([block >> 8, block & 0xFF])
    data = unpad(data)
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("Result is not valid text: wrong key or damaged ciphertext.")


# Тесты

def check(name, condition):
    print(f"[{'PASS' if condition else 'FAIL'}] {name}")


def expect_error(name, func, *args):
    try:
        func(*args)
        print(f"[FAIL] {name} (no error was raised)")
    except ValueError as error:
        print(f"[PASS] {name} -> {error}")


def run_tests():
    print("--- Encrypt / decrypt tests ---")
    for text, key in [("Hi", "1A2B"), ("Hello, Feistel network!", "1234"), ("a", "0000"),
                      ("The quick brown fox jumps over the lazy dog 0123456789", "FFFF")]:
        cipher = encrypt(text, key)
        check(f"D(E(m)) = m for {text!r}, key {key} -> {cipher[:23]}...", decrypt(cipher, key) == text)

    print("--- Known answer (one block, checked by hand in the report) ---")
    result = encrypt_block(KNOWN_BLOCK, make_subkeys(KNOWN_KEY))
    check(f"block {KNOWN_BLOCK:04X}, key {KNOWN_KEY:04X} -> {KNOWN_ANSWER:04X} (got {result:04X})",
          result == KNOWN_ANSWER)

    print("--- Invalid input tests ---")
    expect_error("key too short", encrypt, "Hi", "1A2")
    expect_error("key is not hex", encrypt, "Hi", "XYZ1")
    expect_error("empty text", encrypt, "", "1A2B")
    expect_error("ciphertext is not hex", decrypt, "ZZZZ", "1A2B")
    expect_error("ciphertext has a wrong length", decrypt, "4869 12", "1A2B")
    print("--- Wrong key ---")
    try:
        wrong = decrypt(encrypt("Secret message", "1A2B"), "1A2C")
        check("wrong key does not give the original text", wrong != "Secret message")
    except ValueError as error:
        print(f"[PASS] wrong key is detected -> {error}")


# Лавинный эффект

def avalanche_experiment(block, key):
    # Mеняем по одному биту блока (потом ключа) и считаем отличающиеся биты
    subkeys = make_subkeys(key)
    base = encrypt_block(block, subkeys)
    header = f"{'Original':>8} {'Bit':>3} {'Cipher 1':>8} {'Cipher 2':>8} {'Diff bits':>9}"

    print(f"\nPlaintext avalanche: block {block:04X}, key {key:04X}")
    print(header)
    total = 0
    for bit in range(1, 17):  # бит 1 - старший
        changed = block ^ (1 << (16 - bit))
        cipher2 = encrypt_block(changed, subkeys)
        diff = count_diff_bits(base, cipher2)
        total += diff
        print(f"{block:04X}     {bit:>3} {base:04X}     {cipher2:04X}     {diff:>9}")
    print(f"Average: {total / 16:.2f} of 16 bits")

    print(f"\nKey avalanche: block {block:04X}, key {key:04X}")
    print(header.replace("Original", "Block"))
    total = 0
    for bit in range(1, 17):
        cipher2 = encrypt_block(block, make_subkeys(key ^ (1 << (16 - bit))))
        diff = count_diff_bits(base, cipher2)
        total += diff
        print(f"{block:04X}     {bit:>3} {base:04X}     {cipher2:04X}     {diff:>9}")
    print(f"Average: {total / 16:.2f} of 16 bits")



print("Educational Feistel network (16-bit block, 8 rounds). Not for real data!")
while True:
    print("\n1 - Encrypt text\n2 - Decrypt hex ciphertext\n3 - Run tests\n"
            "4 - Avalanche experiment\n0 - Exit")
    choice = input("Choose: ").strip()
    try:
        if choice == "1":
            text = input("Text: ")
            key = input("Key (4 hex digits): ")
            cipher = encrypt(text, key)
            print("Ciphertext:", cipher)
            ok = decrypt(cipher, key) == text  # автоматическая проверка
            print("Check D(E(m)) = m:", "OK" if ok else "FAILED")
        elif choice == "2":
            cipher = input("Ciphertext (hex): ")
            key = input("Key (4 hex digits): ")
            print("Text:", decrypt(cipher, key))
        elif choice == "3":
            run_tests()
        elif choice == "4":
            block = parse_key(input("Block (4 hex digits, e.g. 4869): "), "Block")
            key = parse_key(input("Key (4 hex digits): "))
            avalanche_experiment(block, key)
        elif choice == "0":
            break
        else:
            print("Please enter 0, 1, 2, 3 or 4.")
    except ValueError as error:
        print("Error:", error)
