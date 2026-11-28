NB = 4   # число 32-битных слов в блоке
NK = 4   # число 32-битных слов в ключе
NR = 10  # число раундов


#Арифметика

def xtime(a):
    """Умножение байта на x (на 02) по модулю x^8 + x^4 + x^3 + x + 1."""
    a <<= 1
    if a & 0x100:        # вышли за пределы байта
        a ^= 0x11B       # вычитаем неприводимый многочлен (это XOR)
    return a


def gmul(a, b):
    """Умножение двух байт в GF(2^8)."""
    result = 0
    while b:
        if b & 1:        # очередной бит множителя равен 1
            result ^= a  # сложение в поле - это XOR
        a = xtime(a)
        b >>= 1
    return result


def ginverse(a):
    """Обратный элемент в GF(2^8). Байт 00 отображается сам в себя."""
    for candidate in range(1, 256):
        if gmul(a, candidate) == 1:
            return candidate
    return 0


#Таблицы замен

def affine(b):
    """Аффинное преобразование: умножение на матрицу 8x8 и XOR с 63."""
    result = 0
    for i in range(8):
        bit = (
            (b >> i)
            ^ (b >> ((i + 4) % 8))
            ^ (b >> ((i + 5) % 8))
            ^ (b >> ((i + 6) % 8))
            ^ (b >> ((i + 7) % 8))
            ^ (0x63 >> i)
        ) & 1
        result |= bit << i
    return result


def build_sboxes():
    """Строит S-box и обратный S-box."""
    sbox = [affine(ginverse(x)) for x in range(256)]
    inv_sbox = [0] * 256
    for x in range(256):
        inv_sbox[sbox[x]] = x
    return sbox, inv_sbox


SBOX, INV_SBOX = build_sboxes()


#Развёртывание ключа

def rot_word(word):
    """Циклический сдвиг слова на один байт влево."""
    return word[1:] + word[:1]


def sub_word(word):
    """Замена каждого байта слова по S-box."""
    return [SBOX[b] for b in word]


def key_expansion(key):
    """Из 16 байт ключа получает 11 раундовых ключей по 16 байт."""
    words = [list(key[4 * i:4 * i + 4]) for i in range(NK)]
    rcon = 0x01

    for i in range(NK, NB * (NR + 1)):   # всего 44 слова
        temp = words[i - 1]
        if i % NK == 0:
            temp = sub_word(rot_word(temp))
            temp[0] ^= rcon              # Rcon влияет только на первый байт
            rcon = xtime(rcon)           # 01, 02, 04, ..., 80, 1b, 36
        words.append([a ^ b for a, b in zip(words[i - NK], temp)])

    round_keys = []
    for r in range(NR + 1):
        round_key = []
        for word in words[NB * r:NB * (r + 1)]:
            round_key += word
        round_keys.append(round_key)
    return round_keys


#Прямые преобразования

def add_round_key(state, round_key):
    """XOR состояния с ключом раунда. Обратна самой себе."""
    return [s ^ k for s, k in zip(state, round_key)]


def sub_bytes(state):
    return [SBOX[b] for b in state]


def shift_rows(state):
    """Строка r сдвигается циклически влево на r байт."""
    result = [0] * 16
    for r in range(4):
        for c in range(4):
            result[r + 4 * c] = state[r + 4 * ((c + r) % 4)]
    return result


def mix_with_matrix(state, first_row):
    """
    Умножает каждый столбец на матрицу 4x4.
    Каждая следующая строка матрицы - это первая, сдвинутая вправо.
    """
    result = [0] * 16
    for c in range(4):
        for r in range(4):
            value = 0
            for i in range(4):
                value ^= gmul(state[i + 4 * c], first_row[(i - r) % 4])
            result[r + 4 * c] = value
    return result


def mix_columns(state):
    return mix_with_matrix(state, [0x02, 0x03, 0x01, 0x01])


#Обратные преобразования

def inv_sub_bytes(state):
    return [INV_SBOX[b] for b in state]


def inv_shift_rows(state):
    """Строка r сдвигается циклически вправо на r байт."""
    result = [0] * 16
    for r in range(4):
        for c in range(4):
            result[r + 4 * c] = state[r + 4 * ((c - r) % 4)]
    return result


def inv_mix_columns(state):
    return mix_with_matrix(state, [0x0E, 0x0B, 0x0D, 0x09])


#Шифрование и РАСшифрование

def show(trace, round_number, step, data):
    if trace:
        print(f"  round {round_number:2}  {step:<14} {bytes(data).hex()}")


def check_length(key, block):
    if len(key) != 16:
        raise ValueError("key must be exactly 16 bytes (32 hex characters)")
    if len(block) != 16:
        raise ValueError("block must be exactly 16 bytes (32 hex characters)")


def encrypt_block(plaintext, key, trace=False):
    check_length(key, plaintext)
    round_keys = key_expansion(key)

    # Начальное сложение с ключом
    state = add_round_key(list(plaintext), round_keys[0])
    show(trace, 0, "AddRoundKey", state)

    # Раунды 1..9
    for r in range(1, NR):
        state = sub_bytes(state)
        show(trace, r, "SubBytes", state)
        state = shift_rows(state)
        show(trace, r, "ShiftRows", state)
        state = mix_columns(state)
        show(trace, r, "MixColumns", state)
        state = add_round_key(state, round_keys[r])
        show(trace, r, "AddRoundKey", state)

    # Последний раунд: без MixColumns
    state = sub_bytes(state)
    show(trace, NR, "SubBytes", state)
    state = shift_rows(state)
    show(trace, NR, "ShiftRows", state)
    state = add_round_key(state, round_keys[NR])
    show(trace, NR, "AddRoundKey", state)

    return bytes(state)


def decrypt_block(ciphertext, key, trace=False):
    check_length(key, ciphertext)
    round_keys = key_expansion(key)

    # Отменяем последний раунд
    state = add_round_key(list(ciphertext), round_keys[NR])
    show(trace, NR, "AddRoundKey", state)
    state = inv_shift_rows(state)
    show(trace, NR, "InvShiftRows", state)
    state = inv_sub_bytes(state)
    show(trace, NR, "InvSubBytes", state)

    # Раунды 9..1 в обратном порядке
    for r in range(NR - 1, 0, -1):
        state = add_round_key(state, round_keys[r])
        show(trace, r, "AddRoundKey", state)
        state = inv_mix_columns(state)
        show(trace, r, "InvMixColumns", state)
        state = inv_shift_rows(state)
        show(trace, r, "InvShiftRows", state)
        state = inv_sub_bytes(state)
        show(trace, r, "InvSubBytes", state)

    # Отменяем начальное сложение с ключом
    state = add_round_key(state, round_keys[0])
    show(trace, 0, "AddRoundKey", state)

    return bytes(state)


#Демонстрация

# Источники контрольных векторов (стандарт NIST FIPS 197):
#   C.1 - редакция 2001 г.: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.197.pdf
#   B   - обновление 2023 г.: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.197-upd1.pdf
TEST_VECTORS = [
    # (название, ключ, открытый блок, ожидаемый шифротекст)
    (
        "FIPS-197 (2001), Appendix C.1",
        "000102030405060708090a0b0c0d0e0f",
        "00112233445566778899aabbccddeeff",
        "69c4e0d86a7b0430d8cdb78070b4c55a",
    ),
    (
        "FIPS-197, Appendix B",
        "2b7e151628aed2a6abf7158809cf4f3c",
        "3243f6a8885a308d313198a2e0370734",
        "3925841d02dc09fbdc118597196a0b32",
    ),
]


def print_round_keys(key):
    print("Round keys:")
    for number, round_key in enumerate(key_expansion(key)):
        print(f"  K{number:<2} {bytes(round_key).hex()}")


def run_tests(trace):
    all_passed = True

    for name, key_hex, plain_hex, expected_hex in TEST_VECTORS:
        key = bytes.fromhex(key_hex)
        plaintext = bytes.fromhex(plain_hex)
        expected = bytes.fromhex(expected_hex)

        print(f"=== Test vector: {name} ===")
        print(f"Key:                 {key.hex()}")
        print(f"Plaintext:           {plaintext.hex()}")
        if trace:
            print_round_keys(key)
            print("Encryption:")

        ciphertext = encrypt_block(plaintext, key, trace)
        print(f"Expected ciphertext: {expected.hex()}")
        print(f"Computed ciphertext: {ciphertext.hex()}")
        encryption_ok = ciphertext == expected
        print(f"Encryption check:    {'OK' if encryption_ok else 'FAILED'}")

        if trace:
            print("Decryption:")
        restored = decrypt_block(ciphertext, key, trace)
        print(f"Restored plaintext:  {restored.hex()}")
        matched = sum(a == b for a, b in zip(plaintext, restored))
        decryption_ok = matched == 16
        print(f"Decryption check:    {'OK' if decryption_ok else 'FAILED'}"
              f" ({matched}/16 bytes match)")
        print()

        all_passed = all_passed and encryption_ok and decryption_ok

    print("All tests passed" if all_passed else "Some tests FAILED")


def ask_trace():
    """Спрашивает, выводить ли промежуточные состояния."""
    return input("Show promejutochnoe states? (y/n): ").strip().lower() == "y"


def read_hex(prompt):
    """Запрашивает 16 байт в hex, пока не будет введено правильное значение."""
    while True:
        text = input(prompt).strip()
        try:
            data = bytes.fromhex(text)
        except ValueError:
            print("Input error: use pairs of hex digits (0-9, a-f)")
            continue
        if len(data) == 16:
            return data
        print("Input error: expected exactly 32 hex characters (16 bytes)")


def run_manual(function):
    """Обрабатывает введённый блок функцией encrypt_block или decrypt_block."""
    key = read_hex("Key (32 hex characters):   ")
    block = read_hex("Block (32 hex characters): ")
    trace = ask_trace()

    if trace:
        print_round_keys(key)
    result = function(block, key, trace)
    print(f"Result: {result.hex()}")


def main():
    while True:
        print()
        print("AES-128 menu")
        print("1 - run test vectors")
        print("2 - encrypt a block")
        print("3 - decrypt a block")
        print("0 - exit")
        choice = input("Choose an option: ").strip()

        if choice == "1":
            run_tests(ask_trace())
        elif choice == "2":
            run_manual(encrypt_block)
        elif choice == "3":
            run_manual(decrypt_block)
        elif choice == "0":
            break
        else:
            print("Unknown option")


if __name__ == "__main__":
    main()