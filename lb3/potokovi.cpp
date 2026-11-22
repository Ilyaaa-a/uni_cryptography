#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

using u8  = uint8_t;
using u32 = uint32_t;
using Bytes = std::vector<u8>;

// ---------- вспомогательное ----------
static u32 rotl(u32 x, int n) { return (x << n) | (x >> (32 - n)); }

static u32 load32_le(const u8* p) {
    return u32(p[0]) | u32(p[1]) << 8 | u32(p[2]) << 16 | u32(p[3]) << 24;
}
static void store32_le(u8* p, u32 v) {
    p[0] = u8(v); p[1] = u8(v >> 8); p[2] = u8(v >> 16); p[3] = u8(v >> 24);
}

static Bytes from_hex(const std::string& s) {
    std::string h;
    for (char c : s) if (!isspace((unsigned char)c)) h += c;
    if (h.size() % 2) { std::cerr << "hex: нечётная длина\n"; std::exit(1); }
    Bytes out(h.size() / 2);
    for (size_t i = 0; i < out.size(); ++i)
        out[i] = (u8)std::stoul(h.substr(2 * i, 2), nullptr, 16);
    return out;
}
static std::string to_hex(const Bytes& b, size_t n = SIZE_MAX) {
    static const char* d = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < b.size() && i < n; ++i) { s += d[b[i] >> 4]; s += d[b[i] & 15]; }
    return s;
}
static void label(const char* t) {
    size_t cps = 0;
    for (const char* p = t; *p; ++p) if ((*p & 0xC0) != 0x80) ++cps;  // считаем символы UTF-8
    std::printf("%s", t);
    for (size_t i = cps; i < 24; ++i) std::printf(" ");
}
static void dump(const char* title, const Bytes& b, size_t n = SIZE_MAX) {
    label(title);
    std::string h = to_hex(b, n);
    for (size_t i = 0; i < h.size(); i += 2) {
        if (i && i % 64 == 0) { std::printf("\n"); label(""); }
        else if (i) std::printf(" ");
        std::printf("%c%c", h[i], h[i + 1]);
    }
    if (n < b.size()) std::printf(" ...");
    std::printf("\n");
}

// ---------- ChaCha20 ----------
// Quarter round: ARX — сложение mod 2^32, XOR, циклический сдвиг.
#define QR(a, b, c, d)                     \
    a += b; d ^= a; d = rotl(d, 16);       \
    c += d; b ^= c; b = rotl(b, 12);       \
    a += b; d ^= a; d = rotl(d, 8);        \
    c += d; b ^= c; b = rotl(b, 7);

class ChaCha20 {
public:
    ChaCha20(const Bytes& key, const Bytes& nonce, u32 counter) {
        if (key.size() != 32 || nonce.size() != 12) {
            std::cerr << "Нужен ключ 32 байта и nonce 12 байт\n"; std::exit(1);
        }
        // Начальное состояние 4x4 слова (RFC 8439 §2.3):
        //  cccccccc  cccccccc  cccccccc  cccccccc   — константа "expand 32-byte k"
        //  kkkkkkkk  kkkkkkkk  kkkkkkkk  kkkkkkkk   — ключ
        //  kkkkkkkk  kkkkkkkk  kkkkkkkk  kkkkkkkk
        //  bbbbbbbb  nnnnnnnn  nnnnnnnn  nnnnnnnn   — счётчик блоков, nonce
        st[0] = 0x61707865; st[1] = 0x3320646e; st[2] = 0x79622d32; st[3] = 0x6b206574;
        for (int i = 0; i < 8; ++i) st[4 + i] = load32_le(&key[4 * i]);
        st[12] = counter;
        for (int i = 0; i < 3; ++i) st[13 + i] = load32_le(&nonce[4 * i]);
        init_counter = counter;
    }

    // Блок гаммы: 20 раундов (10 двойных) + сложение с исходным состоянием.
    void block(u32 counter, u8 out[64]) const {
        u32 x[16];
        std::memcpy(x, st, sizeof x);
        x[12] = counter;
        u32 in[16];
        std::memcpy(in, x, sizeof in);
        for (int i = 0; i < 10; ++i) {
            QR(x[0], x[4], x[8],  x[12]);  // столбцы
            QR(x[1], x[5], x[9],  x[13]);
            QR(x[2], x[6], x[10], x[14]);
            QR(x[3], x[7], x[11], x[15]);
            QR(x[0], x[5], x[10], x[15]);  // диагонали
            QR(x[1], x[6], x[11], x[12]);
            QR(x[2], x[7], x[8],  x[13]);
            QR(x[3], x[4], x[9],  x[14]);
        }
        for (int i = 0; i < 16; ++i) store32_le(out + 4 * i, x[i] + in[i]);
    }

    // Гамма произвольной длины: блоки по 64 байта, счётчик +1 на блок.
    Bytes keystream(size_t len) const {
        Bytes ks(len);
        u8 blk[64];
        u32 ctr = init_counter;
        for (size_t off = 0; off < len; off += 64, ++ctr) {
            block(ctr, blk);
            std::memcpy(&ks[off], blk, std::min<size_t>(64, len - off));
        }
        return ks;
    }

    // Шифрование = расшифрование: C = P XOR гамма.
    Bytes apply(const Bytes& data) const {
        Bytes ks = keystream(data.size()), out(data.size());
        for (size_t i = 0; i < data.size(); ++i) out[i] = data[i] ^ ks[i];
        return out;
    }

    void print_state() const {
        std::printf("Начальное состояние (16 слов):\n");
        for (int r = 0; r < 4; ++r) {
            std::printf("  ");
            for (int c = 0; c < 4; ++c) std::printf("%08x ", st[4 * r + c]);
            std::printf("\n");
        }
    }

private:
    u32 st[16];
    u32 init_counter;
};

// ---------- демонстрация ----------
static bool run(const Bytes& key, const Bytes& nonce, u32 counter,
                const Bytes& pt, const Bytes* expected_ct, const Bytes* expected_ks) {
    dump("Ключ:", key);
    dump("Nonce:", nonce);
    label("Счётчик (нач.):"); std::printf("%u\n", counter);
    label("Длина сообщения:"); std::printf("%zu байт\n", pt.size());

    // 1) шифрование
    ChaCha20 enc(key, nonce, counter);
    enc.print_state();
    Bytes ks = enc.keystream(pt.size());
    dump("Гамма (первые 32 б):", ks, 32);
    dump("Открытый текст:", pt);
    Bytes ct = enc.apply(pt);
    dump("Шифротекст:", ct);

    bool ok = true;
    if (expected_ks) {
        bool m = Bytes(ks.begin(), ks.begin() + expected_ks->size()) == *expected_ks;
        dump("Ожидаемая гамма:", *expected_ks);
        label("Гамма совпадает:"); std::printf("%s\n", m ? "ДА" : "НЕТ");
        ok &= m;
    }
    if (expected_ct) {
        bool m = ct == *expected_ct;
        dump("Ожидаемый шифротекст:", *expected_ct);
        label("Шифротекст совпадает:"); std::printf("%s\n", m ? "ДА" : "НЕТ");
        ok &= m;
    }

    // 2) восстановление начального состояния генератора и расшифрование
    ChaCha20 dec(key, nonce, counter);
    Bytes rec = dec.apply(ct);
    dump("Расшифровано:", rec);
    size_t diff = 0;
    for (size_t i = 0; i < pt.size(); ++i) diff += rec[i] != pt[i];
    label("Побайтное сравнение:"); std::printf("%s (%zu расхождений из %zu байт)\n",
                diff ? "НЕ СОВПАДАЕТ" : "СОВПАДАЕТ", diff, pt.size());
    ok &= diff == 0;
    return ok;
}

// Вопрос 6: два сообщения на одной гамме -> C1 ^ C2 = P1 ^ P2
static void reuse_demo() {
    std::printf("\n=== Повторное использование гаммы (вопрос 6) ===\n");
    Bytes key(32, 0x42), nonce(12, 0x00);
    std::string s1 = "ATTACK AT DAWN!!", s2 = "RETREAT AT NOON!";
    Bytes p1(s1.begin(), s1.end()), p2(s2.begin(), s2.end());
    ChaCha20 c(key, nonce, 0);
    Bytes c1 = c.apply(p1), c2 = c.apply(p2), x(p1.size()), y(p1.size()), r(p1.size());
    for (size_t i = 0; i < p1.size(); ++i) {
        x[i] = c1[i] ^ c2[i];
        y[i] = p1[i] ^ p2[i];
        r[i] = x[i] ^ p1[i];              // знаем P1 -> получаем P2 без ключа
    }
    dump("C1 ^ C2:", x);
    dump("P1 ^ P2:", y);
    label("C1^C2 == P1^P2:"); std::printf("%s\n", x == y ? "ДА — гамма сократилась" : "НЕТ");
    label("(C1^C2)^P1 = P2:"); std::printf("\"%s\"\n", std::string(r.begin(), r.end()).c_str());
}

int main(int argc, char** argv) {
    if (argc >= 5) {
        Bytes key = from_hex(argv[1]), nonce = from_hex(argv[2]);
        u32 counter = (u32)std::stoul(argv[3]);
        Bytes pt;
        if (std::string(argv[4]) == "-t" && argc >= 6) pt.assign(argv[5], argv[5] + std::strlen(argv[5]));
        else pt = from_hex(argv[4]);
        return run(key, nonce, counter, pt, nullptr, nullptr) ? 0 : 1;
    }

    bool all = true;

    // Вектор 1: RFC 8439 §2.4.2 — шифрование 114-байтового сообщения
    std::printf("=== Контрольный вектор 1: RFC 8439, раздел 2.4.2 ===\n");
    {
        Bytes key = from_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        Bytes nonce = from_hex("000000000000004a00000000");
        std::string msg = "Ladies and Gentlemen of the class of '99: If I could offer you only one "
                          "tip for the future, sunscreen would be it.";
        Bytes pt(msg.begin(), msg.end());
        Bytes exp = from_hex(
            "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
            "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8"
            "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
            "5af90bbf74a35be6b40b8eedf2785e42874d");
        std::printf("Текст: \"%s\"\n", msg.c_str());
        all &= run(key, nonce, 1, pt, &exp, nullptr);
    }

    // Вектор 2: RFC 8439 §2.3.2 — один блок гаммы (64 байта)
    std::printf("\n=== Контрольный вектор 2: RFC 8439, раздел 2.3.2 (блок гаммы) ===\n");
    {
        Bytes key = from_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        Bytes nonce = from_hex("000000090000004a00000000");
        Bytes zeros(64, 0);  // P = 0 => C = гамма
        Bytes exp = from_hex(
            "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
            "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e");
        all &= run(key, nonce, 1, zeros, &exp, &exp);
    }

    reuse_demo();

    std::printf("\nИТОГ: %s\n", all ? "все проверки пройдены" : "ЕСТЬ ОШИБКИ");
    return all ? 0 : 1;
}