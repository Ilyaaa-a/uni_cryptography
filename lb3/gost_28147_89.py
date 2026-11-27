#!/usr/bin/env python3
"""Учебная реализация ГОСТ 28147-89 для одного блока и тестирование."""

# Таблица замен S-блоков  id-Gost28147-89-CryptoPro-B-ParamSet https://ru.wikipedia.org/wiki/%D0%93%D0%9E%D0%A1%D0%A2_28147-89
SBOX = (
    (8, 4, 11, 1, 3, 5, 0, 9, 2, 14, 10, 12, 13, 6, 7, 15),
    (0, 1, 2, 10, 4, 13, 5, 12, 9, 7, 3, 15, 11, 8, 6, 14),
    (14, 12, 0, 10, 9, 2, 13, 11, 7, 5, 8, 15, 3, 6, 1, 4),
    (7, 5, 0, 13, 11, 6, 1, 2, 3, 10, 12, 15, 4, 14, 9, 8),
    (2, 7, 12, 15, 9, 5, 10, 11, 1, 4, 0, 13, 6, 8, 14, 3),
    (8, 3, 2, 6, 4, 13, 14, 11, 12, 1, 7, 15, 10, 0, 9, 5),
    (5, 2, 10, 11, 9, 1, 12, 3, 7, 4, 13, 0, 6, 15, 8, 14),
    (0, 4, 11, 14, 8, 3, 7, 1, 10, 2, 9, 6, 15, 13, 5, 12),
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
    expected = bytes.fromhex("3161bae69a45422a")
    # Тестирование: сначала шифруем контрольный блок, затем дешифруем результат.
    ciphertext = encrypt(plaintext, key)
    recovered = decrypt(ciphertext, key)

    print("ГОСТ 28147-89, тестовый набор параметров")
    print(f"Ключ:                    {key.hex()}")
    print(f"Открытый текст:          {plaintext.hex()}")
    print(f"Ожидаемый шифротекст:    {expected.hex()}")
    print(f"Полученный шифротекст:   {ciphertext.hex()}")
    print(f"Расшифрованный текст:    {recovered.hex()}")
    print(f"Шифрование совпало:      {ciphertext == expected}")
    print(f"Расшифрование совпало:   {recovered == plaintext}")
    # Тест успешен только при совпадении контрольного вектора и исходного блока.
    if ciphertext != expected or recovered != plaintext:
        raise SystemExit("Проверка контрольного вектора НЕ ПРОЙДЕНА")


if __name__ == "__main__":
    main()
