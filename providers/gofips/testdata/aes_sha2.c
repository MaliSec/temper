/* aes_sha2.c: AES-CBC, AES-CTR and AES-GCM at every key size, SHA-2,
 * shared and overlapping buffers, and a library context whose default properties
 * are fips=yes, through gofips. Each result is compared with the default
 * provider's; each use outside the approved services must be refused.
 *
 * Build:  cc -o aes_sha2 aes_sha2.c $(pkg-config --cflags --libs openssl)
 * Run:    GODEBUG=fips140=on ./aes_sha2 <dir containing gofips.so>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/provider.h>

static OSSL_LIB_CTX *D, *G;
static int fails, checks, only;
#define CHECK(c, ...) do { char m_[200]; snprintf(m_, sizeof m_, __VA_ARGS__); checks++; \
    if (c) printf("PASS: %s\n", m_); else { printf("FAIL: %s\n", m_); fails++; } } while (0)

static unsigned char KEY[32], IV[16], MSG[4096];
static unsigned rnd_state = 12345;
static unsigned rnd(unsigned n) { rnd_state = rnd_state * 1103515245u + 12345u; return (rnd_state >> 16) % n; }

/* The same calls on two contexts: every return code, length, byte, IV and
 * block offset must agree. */
static int lockstep(const char *name, int enc, int pad, size_t len, const unsigned char *in, int fail_ok,
                    unsigned char *result, size_t *resultlen) {
    EVP_CIPHER *c[2] = {EVP_CIPHER_fetch(D, name, NULL), EVP_CIPHER_fetch(G, name, "fips=yes")};
    EVP_CIPHER_CTX *x[2] = {EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_new()};
    static unsigned char out[2][4200];
    size_t at[2] = {0, 0}, off = 0;
    int same = c[0] && c[1];
    for (int i = 0; same && i < 2; i++)
        same = EVP_CipherInit_ex(x[i], c[i], NULL, KEY, IV, enc) == 1 && EVP_CIPHER_CTX_set_padding(x[i], pad) == 1;
    while (same && off < len) {
        size_t n = 1 + rnd(70);
        int l[2] = {0, 0}, r[2];
        unsigned char iv[2][16];
        if (n > len - off) n = len - off;
        for (int i = 0; i < 2; i++) {
            r[i] = EVP_CipherUpdate(x[i], out[i] + at[i], &l[i], in + off, (int)n);
            at[i] += l[i];
            EVP_CIPHER_CTX_get_updated_iv(x[i], iv[i], 16);
        }
        same = r[0] == 1 && r[1] == 1 && l[0] == l[1] && memcmp(iv[0], iv[1], 16) == 0
               && EVP_CIPHER_CTX_get_num(x[0]) == EVP_CIPHER_CTX_get_num(x[1]);
        off += n;
    }
    int l[2] = {0, 0}, r[2] = {0, 0};
    for (int i = 0; same && i < 2; i++) { r[i] = EVP_CipherFinal_ex(x[i], out[i] + at[i], &l[i]); if (r[i] == 1) at[i] += l[i]; }
    same = same && r[0] == r[1] && (r[0] == 1 || fail_ok) && at[0] == at[1] && memcmp(out[0], out[1], at[0]) == 0;
    if (same && result) { memcpy(result, out[1], at[1]); *resultlen = at[1]; }
    for (int i = 0; i < 2; i++) { EVP_CIPHER_CTX_free(x[i]); EVP_CIPHER_free(c[i]); }
    return same;
}

static void case_modes(void) {
    const char *names[] = {"AES-128-CBC", "AES-192-CBC", "AES-256-CBC", "AES-128-CTR", "AES-192-CTR", "AES-256-CTR"};
    static unsigned char ct[4200], pt[4200];
    for (int k = 0; k < 6; k++) {
        const char *n = names[k];
        int cbc = k < 3, ok = 1, dec = 1;
        EVP_CIPHER *d = EVP_CIPHER_fetch(D, n, NULL), *g = EVP_CIPHER_fetch(G, n, "fips=yes");
        CHECK(d && g, "%s is served with fips=yes", n);
        if (!d || !g) continue;
        CHECK(EVP_CIPHER_get_key_length(d) == EVP_CIPHER_get_key_length(g) && EVP_CIPHER_get_iv_length(d) == EVP_CIPHER_get_iv_length(g)
              && EVP_CIPHER_get_block_size(d) == EVP_CIPHER_get_block_size(g) && EVP_CIPHER_get_mode(d) == EVP_CIPHER_get_mode(g)
              && EVP_CIPHER_get_flags(d) == EVP_CIPHER_get_flags(g) && EVP_CIPHER_get_nid(d) == EVP_CIPHER_get_nid(g),
              "%s: key, IV, block size, mode, flags and NID equal the default provider's", n);
        for (size_t len = 0; len < 100 && ok && dec; len++) {
            size_t cl = 0, pl = 0;
            ok = lockstep(n, 1, 1, len, MSG, 0, ct, &cl);
            dec = ok && lockstep(n, 0, 1, cl, ct, 0, pt, &pl) && pl == len && memcmp(pt, MSG, len) == 0;
        }
        size_t cl = 0, pl = 0;
        CHECK(ok && lockstep(n, 1, 1, 4001, MSG, 0, ct, &cl), "%s: encryption in random pieces, 0 to 99 and 4001 bytes, matches at every call", n);
        CHECK(dec && lockstep(n, 0, 1, cl, ct, 0, pt, &pl) && pl == 4001 && memcmp(pt, MSG, pl) == 0, "%s: decryption matches at every call", n);
        ok = 1;
        for (size_t len = 0; len < 50 && ok; len++) ok = lockstep(n, 1, 0, len, MSG, 1, ct, &cl) && lockstep(n, 0, 0, len, MSG, 1, NULL, NULL);
        CHECK(ok, "%s: with padding off, whole messages match and partial blocks fail alike", n);
        ok = 1;
        if (cbc) {
            for (size_t len = 0; len < 80 && ok; len++) ok = lockstep(n, 0, 1, len, MSG, 1, NULL, NULL);
            CHECK(ok, "%s: input that is not a padded message is judged as by the default provider", n);
        } else {
            unsigned char save[16];
            memcpy(save, IV, 16); memset(IV, 0xff, 16);
            CHECK(lockstep(n, 1, 1, 200, MSG, 0, NULL, NULL), "%s: the counter wraps as in the default provider", n);
            memcpy(IV, save, 16);
        }

        /* in place, a copy mid-message, re-init without an IV, key and IV apart */
        unsigned char a[96], b[96], w[96];
        int l = 0, f = 0, wl = 0, wf = 0;
        EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new(), *y = EVP_CIPHER_CTX_new(), *z = EVP_CIPHER_CTX_new();
        EVP_EncryptInit_ex(z, d, NULL, KEY, IV); EVP_EncryptUpdate(z, w, &wl, MSG, 53); EVP_EncryptFinal_ex(z, w + wl, &wf);
        memcpy(a, MSG, 53);
        ok = EVP_EncryptInit_ex(x, g, NULL, NULL, NULL) == 1 && EVP_EncryptInit_ex(x, NULL, NULL, KEY, NULL) == 1
             && EVP_EncryptUpdate(x, b, &l, MSG, 5) != 1 && EVP_EncryptInit_ex(x, NULL, NULL, NULL, IV) == 1;
        CHECK(ok, "%s: the key and the IV can come apart, and no data is accepted before both", n);
        ok = EVP_EncryptUpdate(x, a, &l, a, 53) == 1 && EVP_EncryptFinal_ex(x, a + l, &f) == 1 && l + f == wl + wf && memcmp(a, w, wl + wf) == 0;
        CHECK(ok, "%s: in-place encryption matches", n);
        int l2 = 0, l3 = 0, f3 = 0;
        ok = EVP_EncryptInit_ex(x, NULL, NULL, NULL, NULL) == 1 && EVP_EncryptUpdate(x, a, &l, MSG, 21) == 1 && EVP_CIPHER_CTX_copy(y, x) == 1
             && EVP_EncryptUpdate(x, a + l, &l2, MSG + 21, 32) == 1 && EVP_EncryptFinal_ex(x, a + l + l2, &f) == 1
             && EVP_EncryptInit_ex(z, NULL, NULL, NULL, NULL) == 1 && EVP_EncryptUpdate(z, w, &wl, MSG, 53) == 1 && EVP_EncryptFinal_ex(z, w + wl, &wf) == 1
             && l + l2 + f == wl + wf && memcmp(a, w, wl + wf) == 0
             && EVP_EncryptUpdate(y, b, &l3, MSG + 21, 32) == 1 && EVP_EncryptFinal_ex(y, b + l3, &f3) == 1 && memcmp(b, w + l, l3 + f3) == 0;
        CHECK(ok, "%s: a re-init without an IV matches, and a copy taken inside it finishes alike", n);
        ok = 1;
        for (int i = 0; i < 24 && ok; i++) {
            static const int used[] = {0, 1, 15, 16, 17, 33};
            EVP_CIPHER_CTX *v[2] = {x, z};
            unsigned char o[2][96], u[2][16];
            int num[2], len[2] = {0, 0};
            for (int j = 0; j < 2 && ok; j++) {
                ok = EVP_CIPHER_CTX_reset(v[j]) == 1 && EVP_EncryptInit_ex(v[j], j ? d : g, NULL, KEY, IV) == 1
                     && EVP_EncryptUpdate(v[j], o[j], &l, MSG, used[i % 6]) == 1
                     && (i / 6 == 0 ? EVP_EncryptInit_ex(v[j], NULL, NULL, NULL, NULL)
                         : i / 6 == 1 ? EVP_EncryptInit_ex(v[j], NULL, NULL, MSG, NULL)
                         : i / 6 == 2 ? EVP_DecryptInit_ex(v[j], NULL, NULL, cbc ? KEY : NULL, NULL) : EVP_CIPHER_CTX_set_num(v[j], 0)) == 1
                     && EVP_CIPHER_CTX_get_updated_iv(v[j], u[j], 16) == 1 && EVP_CipherUpdate(v[j], o[j], &len[j], MSG, 41) == 1;
                num[j] = EVP_CIPHER_CTX_get_num(v[j]);
            }
            ok = ok && len[0] == len[1] && memcmp(o[0], o[1], len[0]) == 0 && memcmp(u[0], u[1], 16) == 0 && (cbc || num[0] == num[1]);
        }
        CHECK(ok, "%s: re-init without an IV, with or without a new key or direction, and num set to 0 match after any number of bytes", n);
        ok = EVP_EncryptInit_ex(x, NULL, NULL, NULL, IV) == 1 && EVP_EncryptInit_ex(z, NULL, NULL, NULL, IV) == 1
             && EVP_Cipher(x, a, MSG, 48) == 48 && EVP_Cipher(z, w, MSG, 48) > 0 && memcmp(a, w, 48) == 0;
        CHECK(ok, "%s: EVP_Cipher matches", n);
        if (cbc) CHECK(EVP_Cipher(x, a, MSG, 47) <= 0, "%s: EVP_Cipher of a partial block is refused", n);
        CHECK(EVP_CIPHER_CTX_set_key_length(x, 8) != 1, "%s: another key length is refused", n);
        EVP_CIPHER_CTX_free(x); EVP_CIPHER_CTX_free(y); EVP_CIPHER_CTX_free(z);
        EVP_CIPHER_free(d); EVP_CIPHER_free(g);
    }
    EVP_CIPHER *e = EVP_CIPHER_fetch(G, "AES-256-ECB", NULL);
    CHECK(e == NULL, "AES-256-ECB is not served");
    EVP_CIPHER_free(e);
}

/* GCM with the default provider, any IV. */
static int ref_gcm(const char *name, const unsigned char *iv, const unsigned char *in, int len, unsigned char *out, unsigned char *tag) {
    EVP_CIPHER *c = EVP_CIPHER_fetch(D, name, NULL);
    EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
    int l = 0, f = 0;
    int ok = EVP_EncryptInit_ex(x, c, NULL, KEY, iv) == 1 && EVP_EncryptUpdate(x, NULL, &l, (const unsigned char *)"aad", 3) == 1
             && EVP_EncryptUpdate(x, out, &l, in, len) == 1 && EVP_EncryptFinal_ex(x, out + l, &f) == 1
             && EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_GET_TAG, 16, tag) == 1;
    EVP_CIPHER_CTX_free(x); EVP_CIPHER_free(c);
    return ok;
}

static int gen_seal(EVP_CIPHER_CTX *x, const unsigned char *in, int len, unsigned char *out, unsigned char *tag, unsigned char *iv) {
    int l = 0, f = 0;
    return EVP_EncryptUpdate(x, NULL, &l, (const unsigned char *)"aad", 3) == 1 && EVP_EncryptUpdate(x, out, &l, in, len) == 1 && l == len
           && EVP_EncryptFinal_ex(x, out + l, &f) == 1 && f == 0 && EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_GET_TAG, 16, tag) == 1
           && EVP_CIPHER_CTX_get_updated_iv(x, iv, 12) == 1;
}

static void case_gcm(void) {
    const char *names[] = {"AES-128-GCM", "AES-192-GCM", "AES-256-GCM"};
    unsigned char ct[600], out[600], want[600], tag[16], wtag[16], iv[12], iv2[12], iv3[12];
    for (int k = 0; k < 3; k++) {
        const char *n = names[k];
        EVP_CIPHER *d = EVP_CIPHER_fetch(D, n, NULL), *g = EVP_CIPHER_fetch(G, n, "fips=yes");
        CHECK(d && g && EVP_CIPHER_get_key_length(d) == EVP_CIPHER_get_key_length(g) && EVP_CIPHER_get_iv_length(d) == EVP_CIPHER_get_iv_length(g)
              && EVP_CIPHER_get_nid(d) == EVP_CIPHER_get_nid(g) && EVP_CIPHER_get_mode(d) == EVP_CIPHER_get_mode(g),
              "%s is served with fips=yes and the default provider's sizes", n);
        if (!d || !g) continue;
        EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new(), *y = EVP_CIPHER_CTX_new();
        int l = 0, f = 0;

        /* nonces from the module */
        int ok = EVP_EncryptInit_ex(x, g, NULL, KEY, NULL) == 1 && gen_seal(x, MSG, 500, ct, tag, iv);
        CHECK(ok && ref_gcm(n, iv, MSG, 500, want, wtag) && memcmp(ct, want, 500) == 0 && memcmp(tag, wtag, 16) == 0,
              "%s: with no IV set, the module generates the nonce and the caller reads it back", n);
        unsigned int gen = 0;
        OSSL_PARAM q[] = {OSSL_PARAM_construct_uint("iv-generated", &gen), OSSL_PARAM_construct_end()};
        CHECK(EVP_CIPHER_CTX_get_params(x, q) == 1 && gen == 1, "%s: iv-generated reports it", n);
        CHECK(EVP_EncryptUpdate(x, ct, &l, MSG, 5) != 1, "%s: a second message needs a re-init", n);
        ok = EVP_EncryptInit_ex(x, NULL, NULL, NULL, NULL) == 1 && EVP_CIPHER_CTX_copy(y, x) == 1
             && gen_seal(x, MSG, 40, ct, tag, iv2) && gen_seal(y, MSG, 40, ct, tag, iv3);
        CHECK(ok && memcmp(iv, iv2, 12) && memcmp(iv, iv3, 12) && memcmp(iv2, iv3, 12), "%s: the next message and a copied ctx each get a new nonce", n);
        ok = EVP_EncryptInit_ex(x, NULL, NULL, KEY, NULL) == 1 && gen_seal(x, MSG, 0, ct, tag, iv2)
             && ref_gcm(n, iv2, MSG, 0, want, wtag) && memcmp(tag, wtag, 16) == 0;
        CHECK(ok, "%s: an empty message under a generated nonce matches", n);
        CHECK(!(EVP_EncryptInit_ex(x, NULL, NULL, NULL, IV) == 1 && EVP_EncryptUpdate(x, ct, &l, MSG, 16) == 1),
              "%s: a key used with generated nonces takes no caller nonce", n);
        CHECK(EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_GCM_SET_IV_FIXED, 4, IV) <= 0, "%s: nor TLS 1.2 record nonces", n);
        EVP_CIPHER_CTX_free(y); y = EVP_CIPHER_CTX_new();
        if (k == 1) {
            CHECK(EVP_EncryptInit_ex(y, g, NULL, KEY, IV) != 1, "%s: encryption under a caller's nonce is refused", n);
            EVP_CIPHER_CTX_free(y); y = EVP_CIPHER_CTX_new();
            ok = EVP_DecryptInit_ex(y, g, NULL, KEY, IV) == 1;
            CHECK(ok && !(EVP_EncryptInit_ex(y, NULL, NULL, KEY, NULL) == 1 && EVP_EncryptUpdate(y, ct, &l, MSG, 16) == 1),
                  "%s: nor under a nonce set for decryption", n);
        } else {
            ok = EVP_EncryptInit_ex(y, g, NULL, KEY, IV) == 1 && EVP_EncryptUpdate(y, ct, &l, MSG, 16) == 1 && EVP_EncryptFinal_ex(y, ct, &f) == 1;
            CHECK(ok && !(EVP_EncryptInit_ex(y, NULL, NULL, KEY, NULL) == 1 && EVP_EncryptUpdate(y, ct, &l, MSG, 16) == 1),
                  "%s: a key used with a caller's nonce gets no generated one", n);
        }
        EVP_CIPHER_CTX_free(y); y = EVP_CIPHER_CTX_new();

        /* decryption: unrelated nonces on one ctx, the tag before or after the data */
        int before = 1, after = 1, forged = 1, untagged = 1;
        EVP_DecryptInit_ex(y, g, NULL, KEY, NULL);
        for (int i = 0; i < 40; i++) {
            int len = i * 13;
            RAND_bytes_ex(D, iv, 12, 0);
            ref_gcm(n, iv, MSG, len, ct, tag);
            before &= EVP_DecryptInit_ex(y, NULL, NULL, NULL, iv) == 1 && EVP_CIPHER_CTX_ctrl(y, EVP_CTRL_AEAD_SET_TAG, 16, tag) == 1
                      && EVP_DecryptUpdate(y, NULL, &l, (const unsigned char *)"aad", 3) == 1 && EVP_DecryptUpdate(y, out, &l, ct, len) == 1 && l == len
                      && EVP_DecryptFinal_ex(y, out, &f) == 1 && memcmp(out, MSG, len) == 0;
            for (int bad = 0; bad < 3; bad++) {
                int off = 0, r = EVP_DecryptInit_ex(y, NULL, NULL, i % 2 ? KEY : NULL, iv) == 1 && EVP_DecryptUpdate(y, NULL, &l, (const unsigned char *)"aad", 3) == 1;
                while (r && off < len) {
                    int piece = 1 + rnd(60);
                    if (piece > len - off) piece = len - off;
                    r = EVP_DecryptUpdate(y, out + off, &l, ct + off, piece) == 1 && l == piece;
                    off += piece;
                }
                if (bad == 1) tag[3] ^= 4;
                if (bad < 2) r = r && EVP_CIPHER_CTX_ctrl(y, EVP_CTRL_AEAD_SET_TAG, 16, tag) == 1;
                int fin = EVP_DecryptFinal_ex(y, out + off, &f);
                if (bad == 0) after &= r && fin == 1 && f == 0 && memcmp(out, MSG, len) == 0;
                if (bad == 1) { forged &= r && fin != 1; tag[3] ^= 4; }
                if (bad == 2) untagged &= r && fin != 1;
            }
        }
        CHECK(before, "%s: 40 messages with unrelated nonces decrypt on one ctx", n);
        CHECK(after, "%s: data in pieces, then the tag, decrypts and final accepts it", n);
        CHECK(forged, "%s: a wrong tag after the data fails at final", n);
        CHECK(untagged, "%s: final without this message's tag fails", n);

        /* a copy inside a message whose tag comes last */
        ref_gcm(n, IV, MSG, 100, ct, tag);
        ok = EVP_DecryptInit_ex(y, NULL, NULL, NULL, IV) == 1 && EVP_DecryptUpdate(y, NULL, &l, (const unsigned char *)"aad", 3) == 1
             && EVP_DecryptUpdate(y, out, &l, ct, 37) == 1;
        EVP_CIPHER_CTX_free(x); x = EVP_CIPHER_CTX_new();
        ok = ok && EVP_CIPHER_CTX_copy(x, y) == 1 && EVP_DecryptUpdate(y, out, &l, ct + 37, 1) == 1
             && EVP_DecryptUpdate(x, out + 37, &l, ct + 37, 63) == 1 && EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_TAG, 16, tag) == 1
             && EVP_DecryptFinal_ex(x, out + 100, &f) == 1 && memcmp(out + 37, MSG + 37, 63) == 0;
        CHECK(ok, "%s: a copy taken between updates finishes on its own", n);
        CHECK(EVP_DecryptUpdate(y, NULL, &l, (const unsigned char *)"aad", 3) != 1, "%s: AAD after data is refused", n);

        /* tag lengths: 96 to 128 bits (SP 5247 Table 6) */
        for (int t = 4; t <= 16; t++) {
            ok = EVP_DecryptInit_ex(y, NULL, NULL, NULL, IV) == 1 && EVP_CIPHER_CTX_ctrl(y, EVP_CTRL_AEAD_SET_TAG, t, tag) == 1
                 && EVP_DecryptUpdate(y, NULL, &l, (const unsigned char *)"aad", 3) == 1 && EVP_DecryptUpdate(y, out, &l, ct, 100) == 1
                 && EVP_DecryptFinal_ex(y, out + 100, &f) == 1 && memcmp(out, MSG, 100) == 0;
            int serve = t == 16 || (t >= 12 && !only);
            if (ok != serve) { CHECK(0, "%s: a %d-byte tag is %s", n, t, serve ? "accepted" : "refused"); break; }
            if (t == 16) CHECK(1, "%s: tags of %s bytes are accepted, shorter ones refused", n, only ? "16" : "12 to 16");
        }
        ok = 1;
        for (int t = 12; t <= 16 && ok; t++) {
            const EVP_CIPHER *c[2] = {g, d};
            int n0[2], n1[2], n2[2];
            for (int j = 0; j < 2 && ok; j++) {
                EVP_CIPHER_CTX_reset(y);
                ok = EVP_DecryptInit_ex(y, c[j], NULL, KEY, IV) == 1;
                n0[j] = EVP_CIPHER_CTX_get_tag_length(y);
                ok = ok && EVP_CIPHER_CTX_ctrl(y, EVP_CTRL_AEAD_SET_TAG, t, tag) == 1;
                n1[j] = EVP_CIPHER_CTX_get_tag_length(y);
                ok = ok && EVP_DecryptInit_ex(y, NULL, NULL, NULL, IV) == 1;
                n2[j] = EVP_CIPHER_CTX_get_tag_length(y);
            }
            if (ok && (n0[0] != n0[1] || n1[0] != n1[1] || n2[0] != n2[1])) {
                printf("  tag %d: gofips %d %d %d, default %d %d %d\n", t, n0[0], n1[0], n2[0], n0[1], n1[1], n2[1]);
                ok = 0;
            }
        }
        CHECK(ok, "%s: the tag length reported before and after setting a tag, and after a re-init, matches", n);
        EVP_CIPHER_CTX_free(x); EVP_CIPHER_CTX_free(y);
        EVP_CIPHER_free(d); EVP_CIPHER_free(g);
    }
}

static void case_sha2(void) {
    const char *names[] = {"SHA2-224", "SHA2-512/224", "SHA2-512/256"};
    for (int k = 0; k < 3; k++) {
        const char *n = names[k];
        EVP_MD *d = EVP_MD_fetch(D, n, NULL), *g = EVP_MD_fetch(G, n, "fips=yes");
        CHECK(d && g && EVP_MD_get_size(d) == EVP_MD_get_size(g) && EVP_MD_get_block_size(d) == EVP_MD_get_block_size(g)
              && EVP_MD_get_type(d) == EVP_MD_get_type(g), "%s is served with fips=yes and the default provider's sizes", n);
        if (!d || !g) continue;
        EVP_MD_CTX *a = EVP_MD_CTX_new(), *b = EVP_MD_CTX_new(), *c = EVP_MD_CTX_new();
        int ok = 1;
        for (int i = 0; i < 60 && ok; i++) {
            unsigned char x[64], y[64], z[64];
            unsigned lx = 0, ly = 0, lz = 0;
            size_t len = rnd(3000), cut = len ? rnd((unsigned)len) : 0;
            ok = EVP_DigestInit_ex(a, d, NULL) == 1 && EVP_DigestUpdate(a, MSG, len) == 1 && EVP_DigestFinal_ex(a, x, &lx) == 1
                 && EVP_DigestInit_ex(b, g, NULL) == 1 && EVP_DigestUpdate(b, MSG, cut) == 1 && EVP_MD_CTX_copy_ex(c, b) == 1
                 && EVP_DigestUpdate(b, MSG + cut, len - cut) == 1 && EVP_DigestFinal_ex(b, y, &ly) == 1
                 && EVP_DigestUpdate(c, MSG + cut, len - cut) == 1 && EVP_DigestFinal_ex(c, z, &lz) == 1
                 && lx == ly && lx == lz && memcmp(x, y, lx) == 0 && memcmp(x, z, lx) == 0;
        }
        CHECK(ok, "%s: 60 messages, in pieces and through copies, match", n);
        EVP_MD_CTX_free(a); EVP_MD_CTX_free(b); EVP_MD_CTX_free(c); EVP_MD_free(d); EVP_MD_free(g);
    }
}

/* default_properties = fips=yes, set before the first random byte */
#define BIG ((1 << 20) + 4096)
static unsigned char *big, *work;

/* The provider collects short digest input (512 bytes) before hashing it:
 * lengths around that, in pieces, with a copy taken part way. */
static void case_digest_buffer(void) {
    const char *names[] = {"SHA2-224", "SHA2-256", "SHA2-384", "SHA2-512", "SHA2-512/224", "SHA2-512/256"};
    const size_t lens[] = {0, 1, 55, 56, 64, 111, 112, 128, 511, 512, 513, 1023, 1024, 1025, 1536, 4096};
    for (int k = 0; k < 6; k++) {
        EVP_MD *g = EVP_MD_fetch(G, names[k], "fips=yes"), *d = EVP_MD_fetch(D, names[k], NULL);
        EVP_MD_CTX *a = EVP_MD_CTX_new(), *b = EVP_MD_CTX_new();
        int ok = g && d && EVP_DigestInit_ex(a, g, NULL) == 1, reuse = ok, again = ok;
        for (int round = 0; ok && round < 40; round++)
            for (size_t i = 0; ok && i < sizeof lens / sizeof *lens; i++) {
                unsigned char want[64], m1[64], m2[64];
                unsigned wl = 0, l1 = 0, l2 = 0;
                size_t off = 0, cut = rnd((unsigned)lens[i] + 1), max = 1 + rnd(700);
                int copied = 0;
                ok = EVP_Digest(MSG, lens[i], want, &wl, d, NULL) == 1 && EVP_DigestInit_ex(a, NULL, NULL) == 1;
                while (ok && (off < lens[i] || !copied)) {
                    size_t n = 1 + rnd((unsigned)max), end = copied ? lens[i] : cut;
                    if (off == end && !copied) { ok = copied = EVP_MD_CTX_copy_ex(b, a) == 1; continue; }
                    if (n > end - off) n = end - off;
                    ok = EVP_DigestUpdate(a, MSG + off, n) == 1 && (!copied || EVP_DigestUpdate(b, MSG + off, n) == 1);
                    off += n;
                }
                ok = ok && EVP_DigestFinal_ex(a, m1, &l1) == 1 && EVP_DigestFinal_ex(b, m2, &l2) == 1
                     && l1 == wl && l2 == wl && memcmp(m1, want, wl) == 0 && memcmp(m2, want, wl) == 0;
                /* data after final must not produce the digest of anything */
                if (ok && EVP_DigestUpdate(a, "x", 1) == 1) again = 0;
            }
        CHECK(ok, "%s: any length in any pieces, and a copy taken part way, match the default provider", names[k]);
        CHECK(again, "%s: input after final is refused", names[k]);
        /* an abandoned message leaves nothing behind */
        for (size_t n = 1; ok && reuse && n <= 4096; n *= 8) {
            unsigned char want[64], m[64];
            unsigned l;
            reuse = EVP_DigestInit_ex(a, NULL, NULL) == 1 && EVP_DigestUpdate(a, MSG, n) == 1 && EVP_DigestInit_ex(a, NULL, NULL) == 1
                    && EVP_DigestUpdate(a, MSG, 9) == 1 && EVP_DigestFinal_ex(a, m, &l) == 1
                    && EVP_Digest(MSG, 9, want, &l, d, NULL) == 1 && memcmp(m, want, l) == 0;
        }
        CHECK(reuse, "%s: init drops an unfinished message", names[k]);
        EVP_MD_CTX_free(a); EVP_MD_CTX_free(b); EVP_MD_free(g); EVP_MD_free(d);
    }
}

/* One message through gofips in pieces of up to max bytes, reading at
 * work+inoff and writing at work+outoff. Returns the output length, -1 on a
 * refusal. */
static int through(EVP_CIPHER *c, int enc, size_t len, unsigned max, size_t inoff, size_t outoff) {
    EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
    size_t off = 0, at = 0;
    int l = 0, ok = EVP_CipherInit_ex(x, c, NULL, KEY, IV, enc) == 1;
    while (ok && off < len) {
        size_t n = 1 + rnd(max);
        if (n > len - off) n = len - off;
        ok = EVP_CipherUpdate(x, work + outoff + at, &l, work + inoff + off, (int)n) == 1;
        off += n; at += l;
    }
    ok = ok && EVP_CipherFinal_ex(x, work + outoff + at, &l) == 1;
    EVP_CIPHER_CTX_free(x);
    return ok ? (int)at + l : -1;
}

static void case_shared_buffers(void) {
    const char *names[] = {"AES-128-CBC", "AES-256-CBC", "AES-128-CTR", "AES-256-CTR"};
    static unsigned char ct[4200];
    for (int k = 0; k < 4; k++) {
        EVP_CIPHER *g = EVP_CIPHER_fetch(G, names[k], "fips=yes"), *d = EVP_CIPHER_fetch(D, names[k], NULL);
        int same = g && d, shifted = same;
        for (int round = 0; same && round < 300; round++) {
            size_t len = rnd(4096), cl;
            unsigned max = 1 + rnd(round % 2 ? 40 : 3000);
            int l = 0, l2 = 0;
            EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
            same = EVP_EncryptInit_ex(x, d, NULL, KEY, IV) == 1 && EVP_EncryptUpdate(x, ct, &l, MSG, (int)len) == 1
                   && EVP_EncryptFinal_ex(x, ct + l, &l2) == 1;
            cl = (size_t)(l + l2);
            EVP_CIPHER_CTX_free(x);
            /* the output of a piece never runs past its input, so writing in place is allowed */
            memcpy(work, MSG, len);
            same = same && through(g, 1, len, 4096, 0, 0) == (int)cl;
            if (same && k >= 2) same = memcmp(work, ct, cl) == 0;
            memcpy(work, ct, cl);
            same = same && through(g, 0, cl, max, 0, 0) == (int)len && memcmp(work, MSG, len) == 0;
            memcpy(work + 8, ct, cl);
            int r = through(g, 0, cl, 4096, 8, 0); /* one piece or more, 8 bytes apart */
            if (r >= 0 && ((size_t)r != len || memcmp(work, MSG, len) != 0)) shifted = 0;
        }
        CHECK(same, "%s: the output buffer may be the input buffer", names[k]);
        CHECK(shifted, "%s: overlapping buffers give the right plaintext or a refusal", names[k]);
        EVP_CIPHER_free(g); EVP_CIPHER_free(d);
    }
}

/* GCM with the output on top of the input, up to messages past the size of
 * buffer the provider keeps. A wrong tag must not leave the plaintext. */
static void case_gcm_shared_buffers(void) {
    const int lens[] = {1, 15, 16, 17, 4080, 4096, 4097, 65536, 1 << 20, BIG - 16};
    EVP_CIPHER *g = EVP_CIPHER_fetch(G, "AES-256-GCM", "fips=yes");
    int seal = g != NULL, open = seal, late = seal, bad = seal, l, l2;
    for (size_t i = 0; seal && i < sizeof lens / sizeof *lens; i++) {
        int n = lens[i];
        unsigned char iv[12], tag[16], ref_tag[16];
        unsigned char *ct = malloc((size_t)n + 16);
        EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
        memcpy(work, big, (size_t)n);
        seal = EVP_EncryptInit_ex(x, g, NULL, KEY, NULL) == 1 && gen_seal(x, work, n, work, tag, iv) && ref_gcm("AES-256-GCM", iv, big, n, ct, ref_tag)
               && memcmp(work, ct, (size_t)n) == 0 && memcmp(tag, ref_tag, 16) == 0;
        EVP_CIPHER_CTX_free(x);
        for (int mode = 0; seal && mode < 3; mode++) { /* tag first, tag last, wrong tag first */
            unsigned char t[16];
            memcpy(t, tag, 16);
            if (mode == 2) t[3] ^= 1;
            memcpy(work, ct, (size_t)n);
            x = EVP_CIPHER_CTX_new();
            int r = EVP_DecryptInit_ex(x, g, NULL, KEY, iv) == 1
                    && EVP_DecryptUpdate(x, NULL, &l, (const unsigned char *)"aad", 3) == 1
                    && (mode == 1 || EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_TAG, 16, t) == 1)
                    && EVP_DecryptUpdate(x, work, &l, work, n) == 1 && l == n
                    && (mode != 1 || EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_TAG, 16, t) == 1)
                    && EVP_DecryptFinal_ex(x, work + l, &l2) == 1 && l2 == 0;
            if (mode == 0) open = open && r && memcmp(work, big, (size_t)n) == 0;
            if (mode == 1) late = late && r && memcmp(work, big, (size_t)n) == 0;
            if (mode == 2) bad = bad && !r && (n < 15 || memcmp(work, big, (size_t)n) != 0);
            EVP_CIPHER_CTX_free(x);
        }
        free(ct);
    }
    CHECK(seal, "AES-256-GCM in place, 1 byte to over 1 MiB: matches the default provider");
    CHECK(open, "AES-256-GCM in place, tag set first: decrypts");
    CHECK(late, "AES-256-GCM in place, tag set last: decrypts");
    CHECK(bad, "AES-256-GCM in place, wrong tag: refused, and the plaintext is not in the buffer");
    EVP_CIPHER_free(g);
}

static void case_strict(const char *dir) {
    OSSL_LIB_CTX *L = OSSL_LIB_CTX_new();
    OSSL_PROVIDER_set_default_search_path(L, dir);
    OSSL_PROVIDER *p = OSSL_PROVIDER_load(L, "gofips"), *b = OSSL_PROVIDER_load(L, "base");
    unsigned char r[64] = {0}, z[64] = {0};
    CHECK(p && b && EVP_set_default_properties(L, "fips=yes") == 1 && RAND_bytes_ex(L, r, sizeof r, 0) == 1 && RAND_priv_bytes_ex(L, r, sizeof r, 0) == 1
          && memcmp(r, z, sizeof r) != 0, "fips=yes by default: random bytes are served");
    EVP_CIPHER *c = EVP_CIPHER_fetch(L, "AES-256-CBC", NULL);
    CHECK(c != NULL, "fips=yes by default: AES-256-CBC, which encrypts session tickets, is served");
    EVP_MD *m = EVP_MD_fetch(L, "SHA1", NULL);
    CHECK(m == NULL, "fips=yes by default: SHA-1 is not");
    EVP_PKEY *k = EVP_PKEY_Q_keygen(L, NULL, "EC", "P-256");
    CHECK(k != NULL, "fips=yes by default: a P-256 key is generated");
    EVP_PKEY_free(k); EVP_MD_free(m); EVP_CIPHER_free(c);
    OSSL_PROVIDER_unload(b); OSSL_PROVIDER_unload(p);
    OSSL_LIB_CTX_free(L);
}

int main(int argc, char **argv) {
    const char *gd = getenv("GODEBUG");
    if (argc < 2) return 2;
    only = gd && strstr(gd, "fips140=only") != NULL;
    setvbuf(stdout, NULL, _IOLBF, 0);
    for (int i = 0; i < 32; i++) KEY[i] = (unsigned char)(i * 7 + 1);
    for (int i = 0; i < 16; i++) IV[i] = (unsigned char)(0xa0 + i);
    for (size_t i = 0; i < sizeof MSG; i++) MSG[i] = (unsigned char)rnd(256);
    D = OSSL_LIB_CTX_new(); G = OSSL_LIB_CTX_new();
    OSSL_PROVIDER_set_default_search_path(G, argv[1]);
    OSSL_PROVIDER *d = OSSL_PROVIDER_load(D, "default"), *g = OSSL_PROVIDER_load(G, "gofips");
    if (!d || !g) { printf("FAIL: provider load\n"); return 1; }
    printf("OpenSSL %s, GODEBUG=%s\n", OpenSSL_version(OPENSSL_VERSION_STRING), gd ? gd : "");
    case_modes();
    case_gcm();
    case_sha2();
    big = malloc(BIG); work = malloc(BIG + 64);
    if (!big || !work) return 1;
    for (size_t i = 0; i < BIG; i++) big[i] = (unsigned char)rnd(256);
    case_digest_buffer();
    case_shared_buffers();
    case_gcm_shared_buffers();
    free(big); free(work);
    case_strict(argv[1]);
    if (fails) printf("AESSHA2: %d of %d checks FAILED\n", fails, checks);
    else printf("AESSHA2: ALL PASS (%d checks)\n", checks);
    OSSL_PROVIDER_unload(g); OSSL_PROVIDER_unload(d);
    OSSL_LIB_CTX_free(G); OSSL_LIB_CTX_free(D);
    return fails != 0;
}
