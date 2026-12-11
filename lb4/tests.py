"""
ЛР4. Пять воспроизводимых тестов из методички.

Запуск:
  python3 tests.py                    — тестовый документ создаётся автоматически
  python3 tests.py путь/к/файлу.pdf   — тесты на своём документе

Все файлы складываются в папку test_run/.
"""

import hashlib
import os
import shutil
import sys
import zipfile

import hybrid
import rsa_manual as rsa

WORK = "test_run"
PASSWORD = "test-password"
results = []   # (тест, входные данные, ожидаемый результат, фактический результат, пройден)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def header(title: str) -> None:
    print("\n" + "=" * 72 + f"\n{title}\n" + "=" * 72)


def record(name, inp, expected, actual, ok):
    results.append((name, inp, expected, actual, ok))
    print(f"ИТОГ: {'ПРОЙДЕН' if ok else 'НЕ ПРОЙДЕН'} — {actual}")


def setup(doc_path):
    if os.path.isdir(WORK):
        shutil.rmtree(WORK)
    os.makedirs(WORK)
    if doc_path is None:
        doc_path = os.path.join(WORK, "test_document.txt")
        text = ("Тестовый документ для ЛР4. Гибридное шифрование: RSA-OAEP + AES-256-GCM.\n" * 50)
        with open(doc_path, "w", encoding="utf-8") as f:
            f.write(text)
    print("Генерация двух пар RSA-3072 (получатель и «чужая» пара)...")
    hybrid.cmd_genkeys(os.path.join(WORK, "keys"), 3072, PASSWORD)
    hybrid.cmd_genkeys(os.path.join(WORK, "other_keys"), 3072, PASSWORD)
    return doc_path


def test1_positive(doc_path):
    header("Тест 1. Положительный: шифрование → пакет → расшифрование правильным ключом")
    pkg = os.path.join(WORK, "package1.zip")
    hybrid.cmd_encrypt(os.path.join(WORK, "keys/public_key.json"), doc_path, pkg)
    print()
    hybrid.cmd_decrypt(os.path.join(WORK, "keys/private_key.json"), pkg,
                       os.path.join(WORK, "restored"), PASSWORD)
    original = open(doc_path, "rb").read()
    restored = open(os.path.join(WORK, "restored", os.path.basename(doc_path)), "rb").read()
    print(f"\nSHA-256 исходного:          {sha(original)}")
    print(f"SHA-256 восстановленного:   {sha(restored)}")
    ok = original == restored
    record("1. Положительный", f"{os.path.basename(doc_path)}, {len(original)} Б, верный ключ",
           "файл восстановлен, SHA-256 совпадает",
           "SHA-256 совпадает, байты идентичны" if ok else "файлы различаются", ok)
    return pkg


def test2_tamper(pkg):
    header("Тест 2. Изменение данных: портим 1 байт в ciphertext.bin")
    meta, ek, ct = hybrid.read_package(pkg)
    pos = len(ct) // 2
    bad = bytearray(ct)
    bad[pos] ^= 0x01
    print(f"Байт №{pos}: {ct[pos]:02x} → {bad[pos]:02x}")
    bad_pkg = os.path.join(WORK, "package_tampered.zip")
    hybrid.write_package(bad_pkg, meta, ek, bytes(bad))
    out_dir = os.path.join(WORK, "restored_tampered")
    try:
        hybrid.cmd_decrypt(os.path.join(WORK, "keys/private_key.json"), bad_pkg, out_dir, PASSWORD)
        ok, msg = False, "документ расшифрован — ошибка не обнаружена"
    except hybrid.HybridError as e:
        print(f"ОШИБКА: {e}")
        saved = os.path.isdir(out_dir) and os.listdir(out_dir)
        ok = not saved
        msg = "ошибка тега GCM, файл не сохранён" if ok else "ошибка, но файл всё равно сохранён"
    record("2. Изменён ciphertext.bin", "1 байт инвертирован", "ошибка проверки тега GCM", msg, ok)


def test3_wrong_key(pkg):
    header("Тест 3. Неверный ключ: открываем пакет закрытым ключом другой пары")
    try:
        hybrid.cmd_decrypt(os.path.join(WORK, "other_keys/private_key.json"), pkg,
                           os.path.join(WORK, "restored_wrong"), PASSWORD)
        ok1 = False
    except hybrid.HybridError as e:
        print(f"ОШИБКА: {e}")
        ok1 = True

    print("\nДополнительно: напрямую расшифровываем encrypted_key.bin чужим ключом (минуя проверку отпечатка)")
    _, ek, _ = hybrid.read_package(pkg)
    other_priv = hybrid.load_private_key(os.path.join(WORK, "other_keys/private_key.json"), PASSWORD)
    try:
        rsa.oaep_decrypt(ek, other_priv)
        ok2 = False
        print("RSA-OAEP: расшифровано (не должно было)")
    except (rsa.DecryptionError, ValueError) as e:
        print(f"RSA-OAEP: {e}")
        ok2 = True
    ok = ok1 and ok2
    record("3. Чужой закрытый ключ", "ключ другой пары RSA-3072",
           "понятная ошибка", "отпечаток не совпал; OAEP тоже отверг ключ" if ok else "ошибки нет", ok)


def test4_reencrypt(doc_path):
    header("Тест 4. Повторное шифрование одного документа")
    pub = os.path.join(WORK, "keys/public_key.json")
    a = os.path.join(WORK, "package_a.zip")
    b = os.path.join(WORK, "package_b.zip")
    hybrid.cmd_encrypt(pub, doc_path, a)
    print()
    hybrid.cmd_encrypt(pub, doc_path, b)
    ma, eka, cta = hybrid.read_package(a)
    mb, ekb, ctb = hybrid.read_package(b)
    print()
    print(f"nonce A: {ma['gcm_nonce_hex']}\nnonce B: {mb['gcm_nonce_hex']}")
    print(f"SHA-256 ciphertext A:    {sha(cta)}\nSHA-256 ciphertext B:    {sha(ctb)}")
    print(f"SHA-256 encrypted_key A: {sha(eka)}\nSHA-256 encrypted_key B: {sha(ekb)}")
    ok = ma["gcm_nonce_hex"] != mb["gcm_nonce_hex"] and cta != ctb and eka != ekb
    record("4. Повторное шифрование", "один документ дважды",
           "nonce, шифротекст и ключ различаются",
           "все три различаются" if ok else "есть совпадения", ok)


def test5_no_secrets(doc_path, pkg):
    header("Тест 5. В пакете нет открытого документа, сеансового ключа и закрытого ключа")
    original = open(doc_path, "rb").read()
    priv = hybrid.load_private_key(os.path.join(WORK, "keys/private_key.json"), PASSWORD)
    _, ek, _ = hybrid.read_package(pkg)
    session_key = rsa.oaep_decrypt(ek, priv)        # достаём ключ только для проверки
    k = rsa.key_size_bytes(priv["n"])

    with zipfile.ZipFile(pkg) as z:
        names = z.namelist()
        blobs = {n: z.read(n) for n in names}
    blobs["(сам ZIP-файл)"] = open(pkg, "rb").read()
    print(f"Файлы в пакете: {', '.join(names)}")

    secrets_to_find = {
        "фрагменты документа (по 32 байта)": [original[i:i + 32] for i in range(0, max(1, len(original) - 31), 32)],
        "сеансовый ключ (bytes)": [session_key],
        "сеансовый ключ (hex)": [session_key.hex().encode()],
        "закрытая экспонента d (bytes)": [rsa.i2osp(priv["d"], k)],
        "закрытая экспонента d (hex)": [format(priv["d"], "x").encode()],
        "простые p и q (hex)": [format(priv["p"], "x").encode(), format(priv["q"], "x").encode()],
        "файл private_key.json": [open(os.path.join(WORK, "keys/private_key.json"), "rb").read()],
    }
    ok = True
    for what, needles in secrets_to_find.items():
        found = [n for n, blob in blobs.items() for nd in needles if nd and nd in blob]
        print(f"  {what:38s}: {'НАЙДЕНО в ' + ', '.join(set(found)) if found else 'не найдено'}")
        ok &= not found
    record("5. Нет секретов в пакете", "поиск документа, сеансового и закрытого ключа",
           "ничего не найдено", "ничего не найдено" if ok else "найдены секреты", ok)


def main():
    doc = sys.argv[1] if len(sys.argv) > 1 else None
    doc = setup(doc)
    size = os.path.getsize(doc)
    header(f"Документ: {doc} ({size} байт)\n"
           "Алгоритмы: AES-256-GCM (nonce 96 бит, тег 128 бит) + RSA-3072-OAEP (SHA-256, MGF1-SHA-256), RSA вручную")
    pkg = test1_positive(doc)
    test2_tamper(pkg)
    test3_wrong_key(pkg)
    test4_reencrypt(doc)
    test5_no_secrets(doc, pkg)

    header("СВОДНАЯ ТАБЛИЦА")
    print(f"{'Тест':28s} | {'Ожидалось':38s} | Результат")
    print("-" * 100)
    for name, inp, exp, act, ok in results:
        print(f"{name:28s} | {exp:38s} | {'OK  ' if ok else 'FAIL'} {act}")
    all_ok = all(r[4] for r in results)
    print(f"\nВСЕГО: {sum(r[4] for r in results)}/{len(results)} тестов пройдено")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
