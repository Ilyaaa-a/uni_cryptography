#!/usr/bin/env python3
"""Учебная реализация ГОСТ 28147-89 для одного блока и тестирование."""

# Тестовый набор таблиц замен ГОСТ 28147-89: 8 строк по 16 значений.
SBOX = (
    (4, 10, 9, 2, 13, 8, 0, 14, 6, 11, 1, 12, 7, 15, 5, 3),
    (14, 11, 4, 12, 6, 13, 15, 10, 2, 3, 8, 1, 0, 7, 5, 9),
    (5, 8, 1, 13, 10, 3, 4, 2, 14, 15, 12, 7, 6, 0, 9, 11),
    (7, 13, 10, 1, 0, 8, 9, 15, 14, 4, 6, 12, 11, 2, 5, 3),
    (6, 12, 7, 1, 5, 15, 13, 8, 4, 10, 9, 14, 0, 3, 11, 2),
    (4, 11, 10, 0, 7, 2, 1, 13, 3, 6, 8, 5, 9, 12, 15, 14),
    (13, 11, 4, 1, 3, 15, 5, 9, 0, 10, 14, 7, 6, 8, 2, 12),
    (1, 15, 13, 0, 5, 7, 10, 4, 9, 2, 3, 14, 6, 11, 8, 12),
)
MASK32 = 0xFFFFFFFF


def _key_words(key: bytes) -> list[int]:
    """Проверяет 256-битный ключ и разбивает его на восемь 32-битных слов."""
    if len(key) != 32:
        raise ValueError("Key must be exactly 32 bytes (256 bits)")
    # Каждое слово ключа читается в порядке big-endian.
    return [int.from_bytes(key[i:i + 4], "big") for i in range(0, 32, 4)]


def _round_function(value: int, key_word: int) -> int:
    """Выполняет сложение по модулю 2^32, замену полубайтов и сдвиг на 11 бит."""
    value = (value + key_word) & MASK32
    substituted = 0
    for i in range(8):
        substituted |= SBOX[i][(value >> (4 * i)) & 0xF] << (4 * i)
    return ((substituted << 11) | (substituted >> 21)) & MASK32


def _crypt(block: bytes, key: bytes, decrypt: bool = False) -> bytes:
    """Шифрует или расшифровывает один блок, меняя порядок раундовых ключей."""
    if len(block) != 8:
        raise ValueError("Block must be exactly 8 bytes (64 bits)")
    words = _key_words(key)
    left = int.from_bytes(block[:4], "little")
    right = int.from_bytes(block[4:], "little")

    # Шифрование: K0..K7 трижды, затем K7..K0; расшифрование идет в обратном порядке.
    schedule = list(range(8)) * 3 + list(range(7, -1, -1))
    if decrypt:
        schedule.reverse()
    for index, key_index in enumerate(schedule):
        result = left ^ _round_function(right, words[key_index])
        left, right = right, result

    # The final Feistel half order is swapped in the serialized result.
    return right.to_bytes(4, "little") + left.to_bytes(4, "little")


def encrypt(block: bytes, key: bytes) -> bytes:
    """Шифрует один 8-байтовый блок заданным 32-байтовым ключом."""
    return _crypt(block, key)


def decrypt(block: bytes, key: bytes) -> bytes:
    """Расшифровывает один 8-байтовый блок заданным 32-байтовым ключом."""
    return _crypt(block, key, decrypt=True)


def main() -> None:
    """Запускает демонстрационный тест и проверяет вектор и обратимость."""
    key = bytes.fromhex("".join(f"{i:02x}" for i in range(32)))
    plaintext = bytes.fromhex("fedcba9876543210")
    expected = bytes.fromhex("4ee901e5c2d8ca3d")
    # Тестирование: сначала шифруем контрольный блок, затем дешифруем результат.
    ciphertext = encrypt(plaintext, key)
    recovered = decrypt(ciphertext, key)

    print("GOST 28147-89, Test parameter set")
    print(f"Key:                 {key.hex()}")
    print(f"Plaintext:           {plaintext.hex()}")
    print(f"Expected ciphertext: {expected.hex()}")
    print(f"Computed ciphertext: {ciphertext.hex()}")
    print(f"Recovered plaintext: {recovered.hex()}")
    print(f"Encryption matches:  {ciphertext == expected}")
    print(f"Decryption matches:  {recovered == plaintext}")
    # Тест успешен только при совпадении контрольного вектора и исходного блока.
    if ciphertext != expected or recovered != plaintext:
        raise SystemExit("Known-answer test FAILED")


if __name__ == "__main__":
    main()
