#!/usr/bin/env python3
"""
Лабораторная работа № 4.

Схема:
  * документ шифруется AES-256-GCM (ключ 256 бит, nonce 96 бит, тег 128 бит);
  * сеансовый ключ шифруется открытым ключом получателя: RSA-3072 / OAEP (SHA-256, MGF1-SHA-256);
  * результат упаковывается в ZIP: metadata.json, encrypted_key.bin, ciphertext.bin.

Нужна библиотека:  pip install cryptography
"""
import base64
import hashlib
import json
import os
import shutil
import sys
import zipfile

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# ---------------------------------------------------------------- параметры
FORMAT_VERSION = 1
RSA_KEY_BITS = 3072          # не менее 2048, рекомендуется 3072
RSA_PUBLIC_EXPONENT = 65537
AES_KEY_BYTES = 32           # 256 бит
GCM_NONCE_BYTES = 12         # 96 бит
GCM_TAG_BYTES = 16           # 128 бит (тег добавляется библиотекой в конец шифротекста)
ALG_SYM = "AES-256-GCM"
ALG_ASYM = "RSA-3072-OAEP-SHA256-MGF1-SHA256"

META_NAME = "metadata.json"
KEY_NAME = "encrypted_key.bin"
CT_NAME = "ciphertext.bin"
MAX_PACKAGE_PART = 2 * 1024 ** 3  # защита от «zip-бомбы»: не читаем части больше 2 ГиБ


class HybridError(Exception):
    """Понятная пользователю ошибка (неверный ключ, повреждённый пакет и т. п.)."""


# ---------------------------------------------------------------- вспомогательное
def _oaep() -> padding.OAEP:
    # Одинаковые параметры OAEP обязаны использоваться и при шифровании, и при расшифровании.
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


def public_key_fingerprint(public_key) -> str:
    """SHA-256 от DER-представления (SubjectPublicKeyInfo) открытого ключа."""
    der = public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(der).hexdigest()


def _aad(meta: dict) -> bytes:
    """
    Дополнительные аутентифицируемые данные (AAD) для GCM: неизменяемые поля метаданных.
    Подмена имени файла, версии, алгоритмов или отпечатка тоже сломает проверку тега.
    """
    fields = {k: meta[k] for k in ("version", "sym_algorithm", "asym_algorithm",
                                   "original_filename", "recipient_key_fingerprint")}
    return json.dumps(fields, sort_keys=True, ensure_ascii=False).encode("utf-8")


# ---------------------------------------------------------------- 1. ключи получателя
def generate_recipient_keys(out_dir: str, password: bytes):
    """Генерирует пару RSA; закрытый ключ сохраняется в PEM, зашифрованном паролем."""
    os.makedirs(out_dir, exist_ok=True)
    private_key = rsa.generate_private_key(
        public_exponent=RSA_PUBLIC_EXPONENT, key_size=RSA_KEY_BITS
    )
    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(password),
    )
    pub_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    priv_path = os.path.join(out_dir, "recipient_private.pem")
    pub_path = os.path.join(out_dir, "recipient_public.pem")

    # закрытый ключ — с правами только для владельца (0600)
    fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(priv_pem)
    with open(pub_path, "wb") as f:
        f.write(pub_pem)
    return priv_path, pub_path, public_key_fingerprint(private_key.public_key())


def load_public_key(path: str):
    try:
        with open(path, "rb") as f:
            key = serialization.load_pem_public_key(f.read())
    except (OSError, ValueError) as e:
        raise HybridError(f"Не удалось загрузить открытый ключ '{path}': {e}")
    if not isinstance(key, rsa.RSAPublicKey):
        raise HybridError("Открытый ключ должен быть ключом RSA.")
    if key.key_size < 2048:
        raise HybridError(f"Размер RSA-ключа {key.key_size} бит слишком мал (нужно ≥ 2048).")
    return key


def load_private_key(path: str, password: bytes):
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError as e:
        raise HybridError(f"Не удалось прочитать закрытый ключ '{path}': {e}")
    try:
        key = serialization.load_pem_private_key(data, password=password)
    except TypeError:
        raise HybridError("Закрытый ключ не защищён паролем, а пароль указан (или наоборот).")
    except ValueError:
        raise HybridError("Не удалось загрузить закрытый ключ: неверный пароль или повреждённый файл.")
    if not isinstance(key, rsa.RSAPrivateKey):
        raise HybridError("Закрытый ключ должен быть ключом RSA.")
    return key


# ---------------------------------------------------------------- 2. отправка
def encrypt_document(doc_path: str, public_key, package_path: str) -> dict:
    """Шифрует документ и сохраняет пакет. Возвращает метаданные."""
    try:
        with open(doc_path, "rb") as f:
            plaintext = f.read()                      # документ как последовательность байтов
    except OSError as e:
        raise HybridError(f"Не удалось прочитать документ '{doc_path}': {e}")

    session_key = AESGCM.generate_key(bit_length=256)  # os.urandom: новый ключ на каждую операцию
    nonce = os.urandom(GCM_NONCE_BYTES)                # новый nonce на каждую операцию

    meta = {
        "version": FORMAT_VERSION,
        "sym_algorithm": ALG_SYM,
        "asym_algorithm": ALG_ASYM,
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "original_filename": os.path.basename(doc_path),
        "original_size": len(plaintext),
        "recipient_key_fingerprint": public_key_fingerprint(public_key),
    }

    # AES-256-GCM: результат = шифротекст || тег (16 байт)
    ciphertext = AESGCM(session_key).encrypt(nonce, plaintext, _aad(meta))
    # Защита сеансового ключа открытым ключом получателя
    encrypted_key = public_key.encrypt(session_key, _oaep())

    with zipfile.ZipFile(package_path, "w", zipfile.ZIP_STORED) as z:
        z.writestr(META_NAME, json.dumps(meta, indent=2, ensure_ascii=False))
        z.writestr(KEY_NAME, encrypted_key)
        z.writestr(CT_NAME, ciphertext)

    del session_key  # сеансовый ключ в пакет не попадает и далее не хранится
    return meta


# ---------------------------------------------------------------- 3. получение
def _read_package(package_path: str):
    try:
        with zipfile.ZipFile(package_path) as z:
            names = set(z.namelist())
            missing = {META_NAME, KEY_NAME, CT_NAME} - names
            if missing:
                raise HybridError(f"В пакете нет обязательных файлов: {', '.join(sorted(missing))}")
            for n in (META_NAME, KEY_NAME, CT_NAME):
                if z.getinfo(n).file_size > MAX_PACKAGE_PART:
                    raise HybridError(f"Файл '{n}' в пакете слишком велик.")
            meta = json.loads(z.read(META_NAME).decode("utf-8"))
            return meta, z.read(KEY_NAME), z.read(CT_NAME)
    except (OSError, zipfile.BadZipFile) as e:
        raise HybridError(f"Не удалось открыть пакет '{package_path}': {e}")
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise HybridError("metadata.json повреждён.")


def decrypt_package(package_path: str, private_key, out_path_or_dir: str,
                    check_fingerprint: bool = True) -> str:
    """
    Расшифровывает пакет. Файл на диск записывается ТОЛЬКО после успешной проверки GCM-тега.
    Возвращает путь к восстановленному файлу.
    """
    meta, encrypted_key, ciphertext = _read_package(package_path)

    # --- проверка метаданных
    try:
        if meta["version"] != FORMAT_VERSION:
            raise HybridError(f"Неподдерживаемая версия формата: {meta['version']}")
        if meta["sym_algorithm"] != ALG_SYM or meta["asym_algorithm"] != ALG_ASYM:
            raise HybridError("Пакет создан с неподдерживаемыми алгоритмами.")
        nonce = base64.b64decode(meta["nonce_b64"], validate=True)
        fingerprint = meta["recipient_key_fingerprint"]
        original_name = meta["original_filename"]
        aad = _aad(meta)
    except KeyError as e:
        raise HybridError(f"В metadata.json отсутствует поле {e}.")
    except ValueError:
        raise HybridError("Некорректное значение nonce в metadata.json.")
    if len(nonce) != GCM_NONCE_BYTES:
        raise HybridError("Длина nonce должна быть 96 бит.")
    if len(ciphertext) < GCM_TAG_BYTES:
        raise HybridError("ciphertext.bin слишком короткий (нет тега аутентификации).")

    # --- пакет предназначен для этого закрытого ключа?
    if check_fingerprint and fingerprint != public_key_fingerprint(private_key.public_key()):
        raise HybridError(
            "Пакет зашифрован для другого получателя: отпечаток открытого ключа не совпадает "
            "с отпечатком предоставленного закрытого ключа. Неверный закрытый ключ."
        )

    # --- восстановление сеансового ключа (RSA-OAEP)
    try:
        session_key = private_key.decrypt(encrypted_key, _oaep())
    except ValueError:
        raise HybridError(
            "Не удалось расшифровать сеансовый ключ: неверный закрытый ключ, "
            "либо encrypted_key.bin повреждён."
        )
    if len(session_key) != AES_KEY_BYTES:
        raise HybridError("Восстановленный сеансовый ключ имеет неверную длину.")

    # --- расшифрование AES-256-GCM с проверкой тега
    try:
        plaintext = AESGCM(session_key).decrypt(nonce, ciphertext, aad)
    except InvalidTag:
        raise HybridError(
            "Проверка тега аутентификации GCM НЕ пройдена: данные изменены или повреждены. "
            "Результат не сохранён."
        )
    finally:
        del session_key

    # --- сохранение (только после успешной проверки)
    if os.path.isdir(out_path_or_dir) or out_path_or_dir.endswith(("/", os.sep)):
        os.makedirs(out_path_or_dir, exist_ok=True)
        # basename защищает от path traversal через поддельное имя в метаданных
        safe_name = os.path.basename(original_name) or "restored_document"
        out_path = os.path.join(out_path_or_dir, safe_name)
    else:
        parent = os.path.dirname(out_path_or_dir)
        if parent:
            os.makedirs(parent, exist_ok=True)
        out_path = out_path_or_dir
    with open(out_path, "wb") as f:
        f.write(plaintext)
    return out_path


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# =====================================================================================
#                                   ТЕСТЫ (запуск файла)
# =====================================================================================
# Все артефакты (ключи, документ, пакеты) остаются в папке test_run/ для демонстрации на защите.
WORK = "test_run"
PASSWORD = b"test-password-123"
results = []   # (название, входные данные, ожидание, факт, ok)


def record(name, inp, expected, actual, ok):
    results.append((name, inp, expected, actual, ok))
    print(f"[{'OK' if ok else 'FAIL'}] {name}\n      вход: {inp}\n      ожидалось: {expected}\n      факт: {actual}\n")


def flip_byte_in_zip(src, dst, member, offset):
    """Копирует пакет, изменяя один байт указанного файла."""
    with zipfile.ZipFile(src) as zin, zipfile.ZipFile(dst, "w", zipfile.ZIP_STORED) as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == member:
                b = bytearray(data)
                b[offset] ^= 0x01
                data = bytes(b)
            zout.writestr(item.filename, data)


def main():
    shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(WORK)

    # ---------- подготовка: ключи получателя, ключи «чужого» получателя, документ
    print("Генерация ключей (RSA-3072)...\n")
    priv_path, pub_path, fp = generate_recipient_keys(f"{WORK}/keys", PASSWORD)
    priv_path2, pub_path2, _ = generate_recipient_keys(f"{WORK}/keys_other", PASSWORD)
    pub = load_public_key(pub_path)
    priv = load_private_key(priv_path, PASSWORD)
    priv_other = load_private_key(priv_path2, PASSWORD)

    doc = f"{WORK}/secret_document.txt"
    secret_marker = "СЕКРЕТНЫЙ ДОКУМЕНТ: проект «Гибрид», номер счёта 40817810099910004312"
    with open(doc, "w", encoding="utf-8") as f:
        f.write((secret_marker + "\n") * 2000)
    doc_size = os.path.getsize(doc)
    doc_hash = sha256_file(doc)
    algs = f"{ALG_SYM} + {ALG_ASYM}"

    # ---------- Тест 1. Положительный
    pkg1 = f"{WORK}/encrypted_package.zip"
    encrypt_document(doc, pub, pkg1)
    restored = decrypt_package(pkg1, priv, f"{WORK}/restored/")
    same = sha256_file(restored) == doc_hash
    with open(doc, "rb") as a, open(restored, "rb") as b:
        same_bytes = a.read() == b.read()
    record("1. Положительный тест",
           f"{os.path.basename(doc)}, {doc_size} байт, {algs}",
           "документ восстановлен, SHA-256 и байты совпадают",
           f"SHA-256 {'совпал' if same else 'НЕ совпал'}, побайтово {'идентичен' if same_bytes else 'отличается'}",
           same and same_bytes)

    # ---------- Тест 2. Изменение данных в ciphertext.bin
    tampered = f"{WORK}/tampered_package.zip"
    flip_byte_in_zip(pkg1, tampered, CT_NAME, 10)
    out2 = f"{WORK}/restored_tampered.txt"
    try:
        decrypt_package(tampered, priv, out2)
        record("2. Изменение ciphertext.bin", "изменён 1 байт (offset 10)",
               "ошибка проверки GCM-тега, файл не создан", "расшифровано без ошибки!", False)
    except HybridError as e:
        ok = "GCM" in str(e) and not os.path.exists(out2)
        record("2. Изменение ciphertext.bin", "изменён 1 байт (offset 10)",
               "ошибка проверки GCM-тега, файл не создан",
               f"ошибка: «{e}»; файл {'не создан' if not os.path.exists(out2) else 'СОЗДАН'}", ok)

    # Дополнительно: изменение тега (последний байт) и метаданных (имя файла из AAD)
    flip_byte_in_zip(pkg1, tampered, CT_NAME, doc_size + GCM_TAG_BYTES - 1)
    try:
        decrypt_package(tampered, priv, out2)
        ok = False
    except HybridError as e:
        ok = "GCM" in str(e)
    record("2a. Изменение тега GCM", "изменён последний байт тега", "ошибка проверки тега", "ошибка тега" if ok else "нет ошибки", ok)

    with zipfile.ZipFile(pkg1) as zin, zipfile.ZipFile(tampered, "w", zipfile.ZIP_STORED) as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == META_NAME:
                m = json.loads(data)
                m["original_filename"] = "evil.exe"
                data = json.dumps(m).encode()
            zout.writestr(item.filename, data)
    try:
        decrypt_package(tampered, priv, out2)
        ok = False
    except HybridError as e:
        ok = "GCM" in str(e)
    record("2b. Подмена имени файла в metadata.json", "original_filename -> evil.exe",
           "ошибка проверки тега (метаданные входят в AAD)", "ошибка тега" if ok else "нет ошибки", ok)

    # ---------- Тест 3. Неверный закрытый ключ
    out3 = f"{WORK}/restored_wrong.txt"
    try:
        decrypt_package(pkg1, priv_other, out3)
        record("3. Неверный закрытый ключ", "ключ другой пары RSA", "понятная ошибка", "расшифровано без ошибки!", False)
    except HybridError as e:
        record("3. Неверный закрытый ключ", "ключ другой пары RSA", "понятная ошибка, файл не создан",
               f"ошибка: «{e}»", not os.path.exists(out3))
    # то же без проверки отпечатка: ошибку должен дать сам RSA-OAEP
    try:
        decrypt_package(pkg1, priv_other, out3, check_fingerprint=False)
        ok, msg = False, "расшифровано без ошибки!"
    except HybridError as e:
        ok, msg = ("сеансовый ключ" in str(e)) and not os.path.exists(out3), str(e)
    record("3a. Неверный ключ, проверка отпечатка отключена", "ключ другой пары RSA, check_fingerprint=False",
           "ошибка RSA-OAEP при расшифровании ключа", f"ошибка: «{msg}»", ok)

    # неверный пароль закрытого ключа
    try:
        load_private_key(priv_path, b"wrong-password")
        ok, msg = False, "ключ загружен!"
    except HybridError as e:
        ok, msg = True, str(e)
    record("3b. Неверный пароль закрытого ключа", "пароль «wrong-password»", "понятная ошибка", msg, ok)

    # ---------- Тест 4. Повторное шифрование
    pkg_a, pkg_b = f"{WORK}/pkg_a.zip", f"{WORK}/pkg_b.zip"
    ma = encrypt_document(doc, pub, pkg_a)
    mb = encrypt_document(doc, pub, pkg_b)
    with zipfile.ZipFile(pkg_a) as za, zipfile.ZipFile(pkg_b) as zb:
        diff_ct = za.read(CT_NAME) != zb.read(CT_NAME)
        diff_key = za.read(KEY_NAME) != zb.read(KEY_NAME)
    diff_nonce = ma["nonce_b64"] != mb["nonce_b64"]
    record("4. Повторное шифрование", "один и тот же документ шифруется дважды",
           "nonce, зашифрованный ключ и шифротекст различаются",
           f"nonce различаются: {diff_nonce}; encrypted_key различаются: {diff_key}; ciphertext различаются: {diff_ct}",
           diff_nonce and diff_key and diff_ct)
    # оба пакета при этом расшифровываются в тот же документ
    ra = decrypt_package(pkg_a, priv, f"{WORK}/restored_a.txt")
    rb = decrypt_package(pkg_b, priv, f"{WORK}/restored_b.txt")
    ok = sha256_file(ra) == sha256_file(rb) == doc_hash
    record("4a. Оба пакета расшифровываются", "pkg_a.zip, pkg_b.zip", "оба дают исходный документ", "SHA-256 совпадает" if ok else "не совпадает", ok)

    # ---------- Тест 5. Пакет не содержит открытый документ, сеансовый ключ и закрытый ключ
    with open(pkg1, "rb") as f:
        raw_pkg = f.read()
    with zipfile.ZipFile(pkg1) as z:
        parts = {n: z.read(n) for n in z.namelist()}
    with open(doc, "rb") as f:
        plain = f.read()
    with open(priv_path, "rb") as f:
        priv_pem = f.read()
    priv_der = priv.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption())
    session_key = priv.decrypt(parts[KEY_NAME], _oaep())  # только для проверки в тесте

    def absent(needle):
        return needle not in raw_pkg and all(needle not in v for v in parts.values())

    no_plain = absent(plain[:64]) and absent(secret_marker.encode("utf-8")[:40])
    no_session = absent(session_key)
    no_priv = absent(priv_der[:64]) and absent(priv_pem[:64]) and absent(b"PRIVATE KEY")
    record("5. Состав пакета", f"файлы в пакете: {sorted(parts)}",
           "нет открытого текста, сеансового ключа и закрытого ключа",
           f"открытый текст отсутствует: {no_plain}; сеансовый ключ отсутствует: {no_session}; закрытый ключ отсутствует: {no_priv}",
           no_plain and no_session and no_priv)

    # ---------- Дополнительно: пустой файл и бинарный файл ~5 МиБ
    for label, data in (("пустой файл", b""), ("бинарный файл 5 МиБ", os.urandom(5 * 1024 * 1024))):
        p_in, p_pkg = f"{WORK}/extra.bin", f"{WORK}/extra.zip"
        with open(p_in, "wb") as f:
            f.write(data)
        encrypt_document(p_in, pub, p_pkg)
        r = decrypt_package(p_pkg, priv, f"{WORK}/extra_restored.bin")
        ok = sha256_file(r) == sha256_file(p_in)
        record(f"6. Дополнительно: {label}", f"{len(data)} байт", "восстановление без потерь", "SHA-256 совпал" if ok else "не совпал", ok)

    # ---------- итог
    failed = [r for r in results if not r[4]]
    print("=" * 70)
    print(f"Итого: {len(results) - len(failed)} из {len(results)} проверок пройдено")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())