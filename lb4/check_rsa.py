"""
Сверка ручного RSA-OAEP с эталонной библиотекой cryptography.

Ручной RSA нельзя проверить только своим же расшифрованием (как и в ЛР3):
ошибка, одинаковая в шифровании и расшифровании, такую проверку пройдёт.
Поэтому сверяемся с независимой реализацией в обе стороны.

Запуск: python3 check_rsa.py
"""

import secrets

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa as lib_rsa

import rsa_manual as rsa

pub, priv = rsa.generate_keypair(3072)
p, q, d, n, e = priv["p"], priv["q"], priv["d"], priv["n"], priv["e"]

# те же числа n, e, d, p, q загружаем в библиотеку
lib_key = lib_rsa.RSAPrivateNumbers(
    p, q, d, d % (p - 1), d % (q - 1), rsa.mod_inverse(q, p),
    lib_rsa.RSAPublicNumbers(e, n),
).private_key()
oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)

msg = secrets.token_bytes(32)   # как сеансовый ключ AES-256

c_manual = rsa.oaep_encrypt(msg, pub)
ok1 = lib_key.decrypt(c_manual, oaep) == msg
print(f"Зашифровано вручную → расшифровано библиотекой:  {'СОВПАДАЕТ' if ok1 else 'ОШИБКА'}")

c_lib = lib_key.public_key().encrypt(msg, oaep)
ok2 = rsa.oaep_decrypt(c_lib, priv) == msg
print(f"Зашифровано библиотекой → расшифровано вручную:  {'СОВПАДАЕТ' if ok2 else 'ОШИБКА'}")

ok3 = rsa.mod_pow(12345, e, n) == pow(12345, e, n)
print(f"mod_pow совпадает со встроенным pow:             {'ДА' if ok3 else 'НЕТ'}")

print("ИТОГ:", "ручной RSA-OAEP совместим с эталоном" if ok1 and ok2 and ok3 else "ЕСТЬ ОШИБКИ")
