/* panictest.c - panic-containment gate.
 *
 * Drives each exported family with panic-shaped inputs (nil pointers,
 * zero lengths, invalid params). The host process must survive every
 * probe with an EVP error, never a signal; a crash leaves a nonzero exit
 * and no final line.
 *
 * Each family section is marked "---- <family> family ----";
 * coverage-check.sh matches these markers against
 * panictest-inventory.txt (see coverage-inventory.sh).
 *
 * Usage: panictest <dir containing gofips.so>
 */
#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/provider.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/param_build.h>
#include <openssl/err.h>
#include <openssl/bn.h>
#include <openssl/rsa.h>
#include <openssl/opensslv.h>

static OSSL_LIB_CTX *G;
static int steps = 0;

/* A crash in the call aborts before "survived" is printed. */
#define PROBE(desc, call) do { steps++; fprintf(stderr, "probe %d: %s\n", steps, desc); fflush(stderr); (void)(call); printf("  survived: %s\n", desc); } while (0)

int main(int argc, char **argv) {
    G = OSSL_LIB_CTX_new();
    OSSL_PROVIDER_set_default_search_path(G, argv[1]);
    if (!OSSL_PROVIDER_load(G, "gofips")) { printf("LOAD FAIL\n"); return 3; }

    /* ---- digest family ---- */
    EVP_MD *md = EVP_MD_fetch(G, "SHA256", NULL);
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    PROBE("digest update nil-in on live ctx", EVP_DigestUpdate(m, NULL, 0));
    PROBE("digest update nonnil-in zerolen", EVP_DigestUpdate(m, "x", 0));
    PROBE("digest final nil-outl", EVP_DigestFinal_ex(m, NULL, NULL));
    PROBE("digest on hostile ctx via fetch-free path", EVP_MD_get_size(md));
    EVP_MD_CTX_free(m);
    EVP_MD_free(md);

    /* ---- mac family ---- */
    EVP_MAC *mac = EVP_MAC_fetch(G, "HMAC", NULL);
    EVP_MAC_CTX *mc = EVP_MAC_CTX_new(mac);
    OSSL_PARAM kp[3] = { OSSL_PARAM_construct_utf8_string("digest", "SHA256", 0),
                         OSSL_PARAM_construct_octet_string("key", (void *)"0123456789abcdef0123", 20),
                         OSSL_PARAM_construct_end() };
    PROBE("mac init nil key with params", EVP_MAC_init(mc, NULL, 0, kp));
    PROBE("mac init short key", EVP_MAC_init(mc, (const unsigned char *)"ab", 2, kp));
    PROBE("mac update nil", EVP_MAC_update(mc, NULL, 4));
    PROBE("mac final nil outl", EVP_MAC_final(mc, NULL, NULL, 32));
    EVP_MAC_CTX *mcd = EVP_MAC_CTX_dup(mc);
    PROBE("mac dup of live ctx usable", mcd ? EVP_MAC_update(mcd, (const unsigned char *)"z", 1) : 0);
    EVP_MAC_CTX_free(mcd);
    EVP_MAC_CTX_free(mc);
    EVP_MAC_free(mac);

    /* ---- cmac family ---- */
    EVP_MAC *cmac = EVP_MAC_fetch(G, "CMAC", NULL);
    EVP_MAC_CTX *cm = EVP_MAC_CTX_new(cmac);
    unsigned char cmo[16];
    size_t cml = 0;
    OSSL_PARAM cp[3] = { OSSL_PARAM_construct_utf8_string("cipher", "AES-128-CBC", 0),
                         OSSL_PARAM_construct_octet_string("key", NULL, 16),
                         OSSL_PARAM_construct_end() };
    PROBE("cmac update before init", EVP_MAC_update(cm, (const unsigned char *)"a", 1));
    PROBE("cmac init nil key param with a size", EVP_MAC_init(cm, NULL, 0, cp));
    cp[1] = OSSL_PARAM_construct_end();
    PROBE("cmac init short key", EVP_MAC_init(cm, (const unsigned char *)"ab", 2, cp));
    PROBE("cmac init, update nil", EVP_MAC_init(cm, (const unsigned char *)"0123456789abcdef", 16, cp) && EVP_MAC_update(cm, NULL, 4));
    PROBE("cmac final small buffer", EVP_MAC_final(cm, cmo, &cml, 4));
    PROBE("cmac final twice", EVP_MAC_final(cm, cmo, &cml, 16) && EVP_MAC_final(cm, cmo, &cml, 16));
    EVP_MAC_CTX_free(cm);
    EVP_MAC_free(cmac);

    /* ---- kbkdf family ---- */
    EVP_KDF *kbk = EVP_KDF_fetch(G, "KBKDF", NULL);
    EVP_KDF_CTX *kbc = EVP_KDF_CTX_new(kbk);
    unsigned char kbo[32];
    OSSL_PARAM kbp[2] = { OSSL_PARAM_construct_octet_string("info", NULL, 12), OSSL_PARAM_construct_end() };
    PROBE("kbkdf derive with nothing set", EVP_KDF_derive(kbc, kbo, 32, NULL));
    PROBE("kbkdf derive nil key buf", EVP_KDF_derive(kbc, NULL, 32, NULL));
    PROBE("kbkdf nil info with a size", EVP_KDF_CTX_set_params(kbc, kbp));
    kbp[0] = OSSL_PARAM_construct_utf8_string("cipher", NULL, 4);
    PROBE("kbkdf nil cipher name", EVP_KDF_CTX_set_params(kbc, kbp));
    kbp[0] = OSSL_PARAM_construct_int("use-l", NULL);
    PROBE("kbkdf nil use-l", EVP_KDF_CTX_set_params(kbc, kbp));
    EVP_KDF_CTX_free(kbc);
    EVP_KDF_free(kbk);

    /* ---- cshake family ---- */
    EVP_MD *csh = EVP_MD_fetch(G, "CSHAKE-128", NULL);
    EVP_MD_CTX *csm = EVP_MD_CTX_new();
    unsigned char cso[32];
    OSSL_PARAM csp[2] = { OSSL_PARAM_construct_utf8_string("customization", NULL, 9), OSSL_PARAM_construct_end() };
    PROBE("cshake nil customization with a size", EVP_DigestInit_ex(csm, csh, NULL) && EVP_MD_CTX_set_params(csm, csp));
    PROBE("cshake update nil-in zerolen", EVP_DigestUpdate(csm, NULL, 0));
    PROBE("cshake output too long", EVP_DigestFinalXOF(csm, cso, 1 << 20));
    EVP_MD_CTX_free(csm);
    EVP_MD_free(csh);

    /* ---- kdf family ---- */
    EVP_KDF *kdf = EVP_KDF_fetch(G, "HKDF", NULL);
    EVP_KDF_CTX *kc = EVP_KDF_CTX_new(kdf);
    OSSL_PARAM kd[3] = { OSSL_PARAM_construct_octet_string("key", (void *)"0123456789abcdef0123456789abcdef", 32),
                         OSSL_PARAM_construct_octet_string("salt", (void *)"salt", 4),
                         OSSL_PARAM_construct_end() };
    unsigned char kb[32];
    PROBE("kdf derive nil key buf", EVP_KDF_derive(kc, NULL, 32, kd));
    PROBE("kdf derive zero len", EVP_KDF_derive(kc, kb, 0, kd));
    PROBE("kdf derive short ikm (below 112-bit floor)", EVP_KDF_derive(kc, kb, 32, kd));
    EVP_KDF_CTX_free(kc);
    EVP_KDF_free(kdf);

    /* ---- tls13kdf family ---- */
    EVP_KDF *t13 = EVP_KDF_fetch(G, "TLS13-KDF", NULL);
    EVP_KDF_CTX *tc = EVP_KDF_CTX_new(t13);
    OSSL_PARAM td[2] = { OSSL_PARAM_construct_octet_string("key", (void *)"0123456789abcdef0123456789abcdef", 32),
                         OSSL_PARAM_construct_end() };
    PROBE("tls13kdf derive nil key buf", EVP_KDF_derive(tc, NULL, 32, td));
    PROBE("tls13kdf derive zero len", EVP_KDF_derive(tc, kb, 0, td));
    EVP_KDF_CTX_free(tc);
    EVP_KDF_free(t13);

    /* ---- cipher family ---- */
    EVP_CIPHER *ci = EVP_CIPHER_fetch(G, "AES-256-GCM", NULL);
    EVP_CIPHER_CTX *cc = EVP_CIPHER_CTX_new();
    unsigned char key32[32]; memset(key32, 1, 32);
    unsigned char iv12[12]; memset(iv12, 9, 12);
    unsigned char ct[64]; int l = 0;
    PROBE("cipher update nil-outl", EVP_EncryptUpdate(cc, ct, NULL, (const unsigned char *)"a", 1));
    PROBE("cipher update nil-in nonnil-len", EVP_EncryptUpdate(cc, ct, &l, NULL, 4));
    PROBE("cipher final nil outl", EVP_EncryptFinal_ex(cc, NULL, NULL));
    PROBE("cipher set tag nil", EVP_CIPHER_CTX_ctrl(cc, EVP_CTRL_AEAD_SET_TAG, 16, NULL));
    PROBE("cipher get tag small buf", EVP_CIPHER_CTX_ctrl(cc, EVP_CTRL_AEAD_GET_TAG, 4, ct));
    /* TLS 1.2 record mode */
    unsigned char aad13[13] = {0, 0, 0, 0, 0, 0, 0, 1, 23, 3, 3, 0, 4};
    PROBE("tls12 aad before the fixed iv", EVP_EncryptInit_ex(cc, ci, NULL, key32, NULL) &&
                                           EVP_CIPHER_CTX_ctrl(cc, EVP_CTRL_AEAD_TLS1_AAD, 13, aad13));
    PROBE("tls12 fixed iv of 12 bytes", EVP_CIPHER_CTX_ctrl(cc, EVP_CTRL_GCM_SET_IV_FIXED, 12, iv12));
    PROBE("tls12 short aad", EVP_CIPHER_CTX_ctrl(cc, EVP_CTRL_GCM_SET_IV_FIXED, 4, iv12) &&
                             EVP_CIPHER_CTX_ctrl(cc, EVP_CTRL_AEAD_TLS1_AAD, 5, aad13));
    PROBE("tls12 record shorter than nonce and tag", EVP_CIPHER_CTX_ctrl(cc, EVP_CTRL_AEAD_TLS1_AAD, 13, aad13) > 0 &&
                                                     EVP_EncryptUpdate(cc, ct, &l, ct, 10));
    PROBE("tls12 aad length disagrees with the record", EVP_CIPHER_CTX_ctrl(cc, EVP_CTRL_AEAD_TLS1_AAD, 13, aad13) > 0 &&
                                                        EVP_EncryptUpdate(cc, ct, &l, ct, 64));
    EVP_CIPHER_CTX_free(cc);
    EVP_CIPHER_free(ci);
    const char *modes[] = {"AES-256-CBC", "AES-256-CTR"};
    for (int i = 0; i < 2; i++) {
        ci = EVP_CIPHER_fetch(G, modes[i], NULL);
        cc = EVP_CIPHER_CTX_new();
        unsigned char iv16[16] = {0};
        PROBE("cbc/ctr update before the key", EVP_EncryptInit_ex(cc, ci, NULL, NULL, NULL) && EVP_EncryptUpdate(cc, ct, &l, iv16, 16));
        PROBE("cbc/ctr final before the key", EVP_EncryptFinal_ex(cc, ct, &l));
        PROBE("cbc/ctr update nil-in nonnil-len", EVP_EncryptInit_ex(cc, NULL, NULL, key32, iv16) && EVP_EncryptUpdate(cc, ct, &l, NULL, 4));
        PROBE("cbc/ctr final nil out", EVP_EncryptFinal_ex(cc, NULL, &l));
        PROBE("cbc/ctr set padding", EVP_CIPHER_CTX_set_padding(cc, 0));
        EVP_CIPHER_CTX_free(cc);
        EVP_CIPHER_free(ci);
    }

    /* ---- keymgmt family ---- */
    EVP_PKEY_CTX *pc = EVP_PKEY_CTX_new_from_name(G, "EC", NULL);
    PROBE("keymgmt fromdata nil params", EVP_PKEY_fromdata(pc, NULL, 0, NULL));
    EVP_PKEY_CTX_free(pc);
    PROBE("keymgmt gen hostile (EVP_PKEY_Q_keygen EC)", (EVP_PKEY_Q_keygen(G, NULL, "EC", "prime256v1") != NULL));
    EVP_PKEY *somek = EVP_PKEY_Q_keygen(G, NULL, "EC", "prime256v1");
    OSSL_PARAM *exp = NULL;
    PROBE("keymgmt export todata", EVP_PKEY_todata(somek, OSSL_KEYMGMT_SELECT_ALL, &exp));
    if (exp) OSSL_PARAM_free(exp);
    EVP_PKEY_free(somek);

    /* ---- keyexch family ---- */
    EVP_PKEY *kA = EVP_PKEY_Q_keygen(G, NULL, "EC", "prime256v1");
    EVP_PKEY_CTX *ec = EVP_PKEY_CTX_new_from_pkey(G, kA, NULL);
    size_t sl = 0;
    PROBE("keyexch derive with no peer", EVP_PKEY_derive(ec, NULL, &sl));
    EVP_PKEY_CTX_free(ec);
    EVP_PKEY_free(kA);

    /* ---- sig family ---- */
    EVP_PKEY *sk = EVP_PKEY_Q_keygen(G, NULL, "EC", "prime256v1");
    EVP_MD_CTX *sm = EVP_MD_CTX_new();
    int sinit = EVP_DigestSignInit(sm, NULL, EVP_sha256(), NULL, sk);
    unsigned char sig[96]; size_t siglen = sizeof sig;
    PROBE("sig digestsign nil msg (after init)", sinit > 0 && EVP_DigestSign(sm, sig, &siglen, NULL, 0));
    EVP_MD_CTX_free(sm);
    /* DigestSign on an uninitialized ctx segfaults inside libcrypto 3.0
     * before reaching the provider, so it is not probed. */
    EVP_MD_CTX *vm = EVP_MD_CTX_new();
    PROBE("sig digestverify nil sig", EVP_DigestVerifyInit(vm, NULL, EVP_sha256(), NULL, sk) > 0 &&
                                       EVP_DigestVerify(vm, NULL, 0, (const unsigned char *)"m", 1));
    EVP_MD_CTX_free(vm);
    EVP_PKEY_free(sk);

    /* ---- sha3 family ---- */
    EVP_MD *s3 = EVP_MD_fetch(G, "SHA3-256", NULL), *shk = EVP_MD_fetch(G, "SHAKE-256", NULL);
    EVP_MD_CTX *s3m = EVP_MD_CTX_new();
    unsigned char s3o[64];
    PROBE("sha3 update nil-in zerolen", EVP_DigestInit_ex(s3m, s3, NULL) && EVP_DigestUpdate(s3m, NULL, 0));
    PROBE("sha3 final nil outl", EVP_DigestFinal_ex(s3m, s3o, NULL));
    PROBE("shake final without an output length", EVP_DigestInit_ex(s3m, shk, NULL) && EVP_DigestFinal_ex(s3m, s3o, NULL));
    PROBE("shake final xof zero length", EVP_DigestInit_ex(s3m, shk, NULL) && EVP_DigestFinalXOF(s3m, s3o, 0));
#if OPENSSL_VERSION_NUMBER >= 0x30300000L
    PROBE("shake squeeze nil out", EVP_DigestInit_ex(s3m, shk, NULL) && EVP_DigestSqueeze(s3m, NULL, 9));
    PROBE("shake squeeze zero length", EVP_DigestSqueeze(s3m, s3o, 0));
    PROBE("shake update and final after squeeze", EVP_DigestSqueeze(s3m, s3o, 9) && (EVP_DigestUpdate(s3m, "x", 1) || EVP_DigestFinalXOF(s3m, s3o, 9)));
#endif
    EVP_MD_CTX_free(s3m);
    EVP_MD_free(s3);
    EVP_MD_free(shk);

    /* ---- pbkdf2 family ---- */
    EVP_KDF *pb = EVP_KDF_fetch(G, "PBKDF2", NULL);
    EVP_KDF_CTX *pbc = EVP_KDF_CTX_new(pb);
    OSSL_PARAM pbp[4] = { OSSL_PARAM_construct_octet_string("pass", (void *)"password", 8),
                          OSSL_PARAM_construct_octet_string("salt", (void *)"s", 1),
                          OSSL_PARAM_construct_utf8_string("digest", "SHA256", 0),
                          OSSL_PARAM_construct_end() };
    PROBE("pbkdf2 derive nil key buf", EVP_KDF_derive(pbc, NULL, 32, pbp));
    PROBE("pbkdf2 derive zero len", EVP_KDF_derive(pbc, kb, 0, pbp));
    PROBE("pbkdf2 derive one-byte salt", EVP_KDF_derive(pbc, kb, 32, pbp));
    EVP_KDF_CTX *pbd = EVP_KDF_CTX_dup(pbc);
    PROBE("pbkdf2 dup of a configured ctx", pbd ? EVP_KDF_derive(pbd, kb, 32, NULL) : 0);
    EVP_KDF_CTX_free(pbd);
    EVP_KDF_CTX_free(pbc);
    EVP_KDF_free(pb);

    /* ---- rsa-keymgmt family ---- */
    unsigned char nb[256];
    memset(nb, 0xa5, sizeof nb);
    nb[0] = 0xc1; nb[255] |= 1;
    BIGNUM *bn_n = BN_bin2bn(nb, sizeof nb, NULL), *bn_e = BN_new();
    BN_set_word(bn_e, 65537);
    unsigned char nle[256], ele[3] = {0x01, 0x00, 0x01};
    BN_bn2nativepad(bn_n, nle, sizeof nle);
    OSSL_PARAM rp[3] = { OSSL_PARAM_construct_BN("n", nle, sizeof nle), OSSL_PARAM_construct_BN("e", ele, sizeof ele),
                         OSSL_PARAM_construct_end() };
    OSSL_PARAM rp_n[2] = { OSSL_PARAM_construct_BN("n", nle, sizeof nle), OSSL_PARAM_construct_end() };
    EVP_PKEY_CTX *rc = EVP_PKEY_CTX_new_from_name(G, "RSA", NULL);
    EVP_PKEY *rk = NULL, *rk2 = NULL;
    PROBE("rsa-keymgmt fromdata nil params", EVP_PKEY_fromdata_init(rc) && EVP_PKEY_fromdata(rc, &rk2, EVP_PKEY_PUBLIC_KEY, NULL));
    PROBE("rsa-keymgmt fromdata without e", EVP_PKEY_fromdata(rc, &rk2, EVP_PKEY_PUBLIC_KEY, rp_n));
    PROBE("rsa-keymgmt fromdata public key", EVP_PKEY_fromdata(rc, &rk, EVP_PKEY_PUBLIC_KEY, rp));
    PROBE("rsa-keymgmt fromdata as a key pair", EVP_PKEY_fromdata(rc, &rk2, EVP_PKEY_KEYPAIR, rp));
    OSSL_PARAM *rexp = NULL;
    PROBE("rsa-keymgmt export todata", rk && EVP_PKEY_todata(rk, OSSL_KEYMGMT_SELECT_ALL, &rexp));
    OSSL_PARAM_free(rexp);
    BIGNUM *rbn = NULL;
    PROBE("rsa-keymgmt get n", rk && EVP_PKEY_get_bn_param(rk, "n", &rbn));
    BN_free(rbn);
    EVP_PKEY *rgk = NULL;
    PROBE("rsa-keymgmt keygen", (rgk = EVP_PKEY_Q_keygen(G, NULL, "RSA", (size_t)2048)) != NULL);
    OSSL_PARAM gnull[2] = { OSSL_PARAM_construct_size_t("bits", NULL), OSSL_PARAM_construct_end() };
    PROBE("rsa-keymgmt gen init, bits with no data", EVP_PKEY_keygen_init(rc) && EVP_PKEY_CTX_set_params(rc, gnull));
    gnull[0] = OSSL_PARAM_construct_BN("e", NULL, 3);
    PROBE("rsa-keymgmt gen e with no data", EVP_PKEY_CTX_set_params(rc, gnull));

    /* ---- rsa-oaep family ---- */
    EVP_PKEY_CTX *oc = rgk ? EVP_PKEY_CTX_new_from_pkey(G, rgk, NULL) : NULL;
    unsigned char ob[256];
    size_t ol = sizeof ob;
    OSSL_PARAM onull[2] = { OSSL_PARAM_construct_int("pad-mode", NULL), OSSL_PARAM_construct_end() };
    PROBE("rsa-oaep encrypt before settings", oc && EVP_PKEY_encrypt_init(oc) && EVP_PKEY_encrypt(oc, ob, &ol, ob, 16));
    PROBE("rsa-oaep pad mode with no data", oc && EVP_PKEY_CTX_set_params(oc, onull));
    onull[0] = OSSL_PARAM_construct_utf8_string("digest", NULL, 4);
    PROBE("rsa-oaep digest with no data", oc && EVP_PKEY_CTX_set_params(oc, onull));
    onull[0] = OSSL_PARAM_construct_octet_string("oaep-label", NULL, 4);
    PROBE("rsa-oaep label with no data", oc && EVP_PKEY_CTX_set_params(oc, onull));
    PROBE("rsa-oaep settings", oc && EVP_PKEY_CTX_set_rsa_padding(oc, RSA_PKCS1_OAEP_PADDING) > 0
                                && EVP_PKEY_CTX_set_rsa_oaep_md_name(oc, "SHA2-256", NULL) > 0);
    PROBE("rsa-oaep encrypt nil-in nonzero len", oc && (ol = sizeof ob, EVP_PKEY_encrypt(oc, ob, &ol, NULL, 16)));
    PROBE("rsa-oaep encrypt nil-in zero len", oc && (ol = sizeof ob, EVP_PKEY_encrypt(oc, ob, &ol, NULL, 0)));
    PROBE("rsa-oaep decrypt garbage", oc && EVP_PKEY_decrypt_init(oc) > 0 && EVP_PKEY_CTX_set_rsa_padding(oc, RSA_PKCS1_OAEP_PADDING) > 0
                                       && EVP_PKEY_CTX_set_rsa_oaep_md_name(oc, "SHA2-256", NULL) > 0
                                       && (ol = sizeof ob, EVP_PKEY_decrypt(oc, ob, &ol, nb, sizeof nb)));
    PROBE("rsa-oaep decrypt empty", oc && (ol = sizeof ob, EVP_PKEY_decrypt(oc, ob, &ol, nb, 0)));
    EVP_PKEY_CTX_free(oc);
    EVP_PKEY_free(rgk);
    EVP_PKEY_CTX_free(rc);
    EVP_PKEY_free(rk2);

    /* ---- rsa-sig family ---- */
    EVP_MD_CTX *rv = EVP_MD_CTX_new();
    PROBE("rsa-sig digestverify nil sig", rk && EVP_DigestVerifyInit_ex(rv, NULL, "SHA2-256", G, NULL, rk, NULL) > 0
                                         && EVP_DigestVerify(rv, NULL, 0, (const unsigned char *)"m", 1));
    PROBE("rsa-sig digestverify garbage sig", rk && EVP_DigestVerifyInit_ex(rv, NULL, "SHA2-256", G, NULL, rk, NULL) > 0
                                             && EVP_DigestVerify(rv, nb, sizeof nb, (const unsigned char *)"m", 1));
    PROBE("rsa-sig update nil-in nonzero len", rk && EVP_DigestVerifyInit_ex(rv, NULL, "SHA2-256", G, NULL, rk, NULL) > 0
                                              && EVP_DigestVerifyUpdate(rv, NULL, 4));
    PROBE("rsa-sig final nil sig", EVP_DigestVerifyFinal(rv, NULL, 0));
    EVP_MD_CTX_free(rv);
    EVP_PKEY_CTX *rvc = rk ? EVP_PKEY_CTX_new_from_pkey(G, rk, NULL) : NULL;
    PROBE("rsa-sig verify with no digest set", rvc && EVP_PKEY_verify_init(rvc) && EVP_PKEY_verify(rvc, nb, sizeof nb, nb, 32));
    PROBE("rsa-sig pss saltlen junk", rvc && EVP_PKEY_CTX_set_rsa_padding(rvc, RSA_PKCS1_PSS_PADDING) > 0
                                      && EVP_PKEY_CTX_set_rsa_pss_saltlen(rvc, -99));
    PROBE("rsa-sig sign init with a public key", rvc && EVP_PKEY_sign_init(rvc));
    EVP_PKEY_CTX_free(rvc);
    BIGNUM *pv[8] = {bn_n, bn_e};
    static const char *pn[8] = {"n", "e", "d", "rsa-factor1", "rsa-factor2", "rsa-exponent1", "rsa-exponent2", "rsa-coefficient1"};
    OSSL_LIB_CTX *D = OSSL_LIB_CTX_new();
    OSSL_PROVIDER *dp = OSSL_PROVIDER_load(D, "default");
    EVP_PKEY *def = EVP_PKEY_Q_keygen(D, NULL, "RSA", (size_t)2048), *rsk = NULL, *junk = NULL;
    OSSL_PARAM_BLD *jb = OSSL_PARAM_BLD_new(), *rsb = OSSL_PARAM_BLD_new();
    BIGNUM *rsv[8] = {0};
    for (int i = 0; i < 8; i++) {
        if (i > 1) pv[i] = bn_n;
        OSSL_PARAM_BLD_push_BN(jb, pn[i], pv[i]);
        EVP_PKEY_get_bn_param(def, pn[i], &rsv[i]);
        OSSL_PARAM_BLD_push_BN(rsb, pn[i], rsv[i]);
    }
    OSSL_PARAM *jp = OSSL_PARAM_BLD_to_param(jb), *rsp = OSSL_PARAM_BLD_to_param(rsb);
    rc = EVP_PKEY_CTX_new_from_name(G, "RSA", NULL);
    PROBE("rsa-keymgmt fromdata garbage private values", EVP_PKEY_fromdata_init(rc) && EVP_PKEY_fromdata(rc, &junk, EVP_PKEY_KEYPAIR, jp) > 0);
    PROBE("rsa-keymgmt fromdata private key", EVP_PKEY_fromdata(rc, &rsk, EVP_PKEY_KEYPAIR, rsp) > 0);
    EVP_PKEY_CTX_free(rc);
    rexp = NULL;
    PROBE("rsa-keymgmt export todata private", rsk && EVP_PKEY_todata(rsk, EVP_PKEY_KEYPAIR, &rexp));
    OSSL_PARAM_free(rexp);
    EVP_PKEY *rsd = rsk ? EVP_PKEY_dup(rsk) : NULL;
    PROBE("rsa-keymgmt dup private", rsd != NULL);
    EVP_PKEY_free(rsd);
    unsigned char rso[256];
    size_t rsl = sizeof rso;
    rvc = rsk ? EVP_PKEY_CTX_new_from_pkey(G, rsk, NULL) : NULL;
    PROBE("rsa-sig sign with no digest set", rvc && EVP_PKEY_sign_init(rvc) > 0 && EVP_PKEY_sign(rvc, rso, &rsl, nb, 32) > 0);
    rsl = 3;
    PROBE("rsa-sig sign short buffer", rvc && EVP_PKEY_CTX_set_signature_md(rvc, EVP_sha256()) > 0 && EVP_PKEY_sign(rvc, rso, &rsl, nb, 32) > 0);
    rsl = sizeof rso;
    PROBE("rsa-sig sign nil tbs", rvc && EVP_PKEY_sign(rvc, rso, &rsl, NULL, 32) > 0);
    PROBE("rsa-sig sign wrong tbs length", rvc && EVP_PKEY_sign(rvc, rso, &rsl, nb, 7) > 0);
    PROBE("rsa-sig sign size query", rvc && EVP_PKEY_sign(rvc, NULL, &rsl, nb, 32) > 0);
    EVP_PKEY_CTX_free(rvc);
    EVP_MD_CTX *rs = EVP_MD_CTX_new();
    rsl = sizeof rso;
    PROBE("rsa-sig digestsign nil tbs", rsk && EVP_DigestSignInit_ex(rs, NULL, "SHA2-256", G, NULL, rsk, NULL) > 0
                                        && EVP_DigestSign(rs, rso, &rsl, NULL, 9) > 0);
    PROBE("rsa-sig digestsign update nil-in nonzero len", rsk && EVP_DigestSignInit_ex(rs, NULL, "SHA2-256", G, NULL, rsk, NULL) > 0
                                                          && EVP_DigestSignUpdate(rs, NULL, 4) > 0);
    PROBE("rsa-sig digestsign final", EVP_DigestSignFinal(rs, rso, &rsl) > 0);
    EVP_MD_CTX_free(rs);
    for (int i = 0; i < 8; i++) BN_free(rsv[i]);
    OSSL_PARAM_free(jp); OSSL_PARAM_free(rsp);
    OSSL_PARAM_BLD_free(jb); OSSL_PARAM_BLD_free(rsb);
    EVP_PKEY_free(def); EVP_PKEY_free(rsk); EVP_PKEY_free(junk);
    OSSL_PROVIDER_unload(dp);
    OSSL_LIB_CTX_free(D);
    EVP_PKEY_free(rk);
    BN_free(bn_n);
    BN_free(bn_e);

    /* ---- tls1prf family ---- */
    EVP_KDF *prfk = EVP_KDF_fetch(G, "TLS1-PRF", NULL);
    EVP_KDF_CTX *prfc = prfk ? EVP_KDF_CTX_new(prfk) : NULL;
    unsigned char prfo[48];
    OSSL_PARAM prfp[4] = {OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA2-256", 0),
                        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SECRET, NULL, 0),
                        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SEED, NULL, 0), OSSL_PARAM_construct_end()};
    PROBE("tls1prf derive with nothing set", prfc && EVP_KDF_derive(prfc, prfo, sizeof prfo, NULL));
    PROBE("tls1prf derive empty secret and seed", prfc && EVP_KDF_derive(prfc, prfo, sizeof prfo, prfp));
    PROBE("tls1prf derive zero length", prfc && EVP_KDF_derive(prfc, prfo, 0, prfp));
    PROBE("tls1prf nil-data seed with a size", (prfp[2] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SEED, NULL, 9),
                                               prfc && EVP_KDF_CTX_set_params(prfc, prfp)));
    PROBE("tls1prf dup and reset", (EVP_KDF_CTX_free(prfc ? EVP_KDF_CTX_dup(prfc) : NULL), prfc ? (EVP_KDF_CTX_reset(prfc), 0) : 0));
    EVP_KDF_CTX_free(prfc);
    EVP_KDF_free(prfk);

    /* ---- hmac-keymgmt family ---- */
    static const unsigned char hk[32] = "an HMAC key of thirty-two bytes";
    EVP_PKEY *hkey = EVP_PKEY_new_raw_private_key_ex(G, "HMAC", NULL, hk, sizeof hk);
    EVP_PKEY *hshort = EVP_PKEY_new_raw_private_key_ex(G, "HMAC", NULL, hk, 4);
    PROBE("hmac-keymgmt empty key", (EVP_PKEY_free(EVP_PKEY_new_raw_private_key_ex(G, "HMAC", NULL, NULL, 0)), 0));
    PROBE("hmac-keymgmt export", hkey && EVP_PKEY_get_raw_private_key(hkey, nb, &(size_t){sizeof nb}));
    PROBE("hmac-keymgmt eq", hkey && hshort && EVP_PKEY_eq(hkey, hshort));
    PROBE("hmac-keymgmt dup", (EVP_PKEY_free(hkey ? EVP_PKEY_dup(hkey) : NULL), 0));

    /* ---- hmac-sig family ---- */
    EVP_MD_CTX *hs = EVP_MD_CTX_new();
    size_t hl = sizeof nb;
    PROBE("hmac-sig short key", hshort && EVP_DigestSignInit_ex(hs, NULL, "SHA2-256", G, NULL, hshort, NULL));
    PROBE("hmac-sig sha1", hkey && EVP_DigestSignInit_ex(hs, NULL, "SHA1", G, NULL, hkey, NULL));
    PROBE("hmac-sig no digest", hkey && EVP_DigestSignInit_ex(hs, NULL, NULL, G, NULL, hkey, NULL));
    PROBE("hmac-sig update nil-in nonzero len", hkey && EVP_DigestSignInit_ex(hs, NULL, "SHA2-256", G, NULL, hkey, NULL) > 0
                                               && EVP_DigestSignUpdate(hs, NULL, 4));
    PROBE("hmac-sig final small buffer", hkey && EVP_DigestSignInit_ex(hs, NULL, "SHA2-256", G, NULL, hkey, NULL) > 0
                                        && EVP_DigestSignFinal(hs, nb, &(size_t){4}));
    PROBE("hmac-sig final", hkey && EVP_DigestSignInit_ex(hs, NULL, "SHA2-256", G, NULL, hkey, NULL) > 0
                            && EVP_DigestSignFinal(hs, nb, &hl));
    PROBE("hmac-sig verify init", hkey && EVP_DigestVerifyInit_ex(hs, NULL, "SHA2-256", G, NULL, hkey, NULL));
    EVP_MD_CTX_free(hs);
    EVP_PKEY_free(hkey);
    EVP_PKEY_free(hshort);

    /* ---- ed25519-keymgmt family ---- */
    memset(nb, 0xff, sizeof nb);
    EVP_PKEY_CTX *edc = EVP_PKEY_CTX_new_from_name(G, "ED25519", NULL);
    EVP_PKEY *edk = NULL, *edbad = NULL, *edj = NULL;
    OSSL_PARAM edp[3] = {OSSL_PARAM_construct_octet_string("pub", nb, 32), OSSL_PARAM_construct_end(), OSSL_PARAM_construct_end()};
    PROBE("ed25519-keymgmt fromdata nil params", EVP_PKEY_fromdata_init(edc) > 0 && EVP_PKEY_fromdata(edc, &edj, EVP_PKEY_KEYPAIR, NULL) > 0);
    PROBE("ed25519-keymgmt fromdata junk point", EVP_PKEY_fromdata(edc, &edbad, EVP_PKEY_PUBLIC_KEY, edp) > 0);
    edp[0] = OSSL_PARAM_construct_octet_string("priv", NULL, 32);
    PROBE("ed25519-keymgmt fromdata nil-data key", EVP_PKEY_fromdata(edc, &edj, EVP_PKEY_KEYPAIR, edp) > 0);
    PROBE("ed25519-keymgmt keygen", EVP_PKEY_keygen_init(edc) > 0 && EVP_PKEY_keygen(edc, &edk) > 0);
    exp = NULL;
    PROBE("ed25519-keymgmt export todata", edk && EVP_PKEY_todata(edk, OSSL_KEYMGMT_SELECT_ALL, &exp));
    OSSL_PARAM_free(exp);
    PROBE("ed25519-keymgmt eq and dup", (EVP_PKEY_free(edk ? EVP_PKEY_dup(edk) : NULL), edk && edbad && EVP_PKEY_eq(edk, edbad)));
    EVP_PKEY_CTX_free(edc);

    /* ---- ed25519-sig family ---- */
    EVP_MD_CTX *eds = EVP_MD_CTX_new();
    EVP_PKEY_CTX *edpc = NULL;
    size_t edl = 64;
    OSSL_PARAM edctx[2] = {OSSL_PARAM_construct_octet_string("context-string", NULL, 9), OSSL_PARAM_construct_end()};
    PROBE("ed25519-sig sign nil msg", edk && EVP_DigestSignInit_ex(eds, &edpc, NULL, G, NULL, edk, NULL) > 0 && EVP_DigestSign(eds, nb, &edl, NULL, 9));
    PROBE("ed25519-sig nil-data context with a size", edpc && EVP_PKEY_CTX_set_params(edpc, edctx) > 0);
    PROBE("ed25519-sig nil params", edpc && EVP_PKEY_CTX_set_params(edpc, NULL) > 0);
    PROBE("ed25519-sig short buffer", edpc && EVP_DigestSign(eds, nb, &(size_t){5}, (const unsigned char *)"m", 1));
    PROBE("ed25519-sig verify nil sig", edk && EVP_DigestVerifyInit_ex(eds, NULL, NULL, G, NULL, edk, NULL) > 0 && EVP_DigestVerify(eds, NULL, 0, (const unsigned char *)"m", 1) > 0);
    PROBE("ed25519-sig verify with a junk point", edbad && EVP_DigestVerifyInit_ex(eds, NULL, NULL, G, NULL, edbad, NULL) > 0 && EVP_DigestVerify(eds, nb, 64, (const unsigned char *)"m", 1) > 0);
    PROBE("ed25519-sig sign with a public key", edbad && EVP_DigestSignInit_ex(eds, NULL, NULL, G, NULL, edbad, NULL) > 0 && EVP_DigestSign(eds, nb, &edl, (const unsigned char *)"m", 1) > 0);
    EVP_MD_CTX_free(eds);
    EVP_PKEY_free(edk);
    EVP_PKEY_free(edbad);

    /* ---- mlkem-keymgmt family ---- */
    static unsigned char kct[2048];
    static const char *kn[] = {"ML-KEM-768", "ML-KEM-1024", "SecP384r1MLKEM1024"};
    EVP_PKEY *kk[3] = {0};
    memset(kct, 0xff, sizeof kct);
    for (int i = 0; i < 3; i++) {
        EVP_PKEY_CTX *kg = EVP_PKEY_CTX_new_from_name(G, kn[i], NULL);
        EVP_PKEY *kj = NULL;
        OSSL_PARAM jp1[2] = {OSSL_PARAM_construct_octet_string("pub", kct, 1184), OSSL_PARAM_construct_end()};
        OSSL_PARAM jp2[2] = {OSSL_PARAM_construct_octet_string("seed", NULL, 64), OSSL_PARAM_construct_end()};
        printf("  %s\n", kn[i]);
        PROBE("mlkem-keymgmt fromdata nil params", kg && EVP_PKEY_fromdata_init(kg) > 0 && EVP_PKEY_fromdata(kg, &kj, EVP_PKEY_KEYPAIR, NULL) > 0);
        PROBE("mlkem-keymgmt fromdata junk public key", kg && EVP_PKEY_fromdata(kg, &kj, EVP_PKEY_PUBLIC_KEY, jp1) > 0);
        PROBE("mlkem-keymgmt fromdata nil-data seed", kg && EVP_PKEY_fromdata(kg, &kj, EVP_PKEY_KEYPAIR, jp2) > 0);
        PROBE("mlkem-keymgmt gen nil-data seed", kg && EVP_PKEY_keygen_init(kg) > 0 && EVP_PKEY_CTX_set_params(kg, jp2) > 0);
        PROBE("mlkem-keymgmt keygen", kg && EVP_PKEY_keygen_init(kg) > 0 && EVP_PKEY_keygen(kg, &kk[i]) > 0);
        PROBE("mlkem-keymgmt set a junk share", kk[i] && EVP_PKEY_set1_encoded_public_key(kk[i], kct, 7) > 0);
        exp = NULL;
        PROBE("mlkem-keymgmt export todata", kk[i] && EVP_PKEY_todata(kk[i], OSSL_KEYMGMT_SELECT_ALL, &exp));
        OSSL_PARAM_free(exp);
        PROBE("mlkem-keymgmt dup and eq", (EVP_PKEY_free(kk[i] ? EVP_PKEY_dup(kk[i]) : NULL), kk[i] && kk[0] && EVP_PKEY_eq(kk[i], kk[0])));
        EVP_PKEY_free(kj);
        EVP_PKEY_CTX_free(kg);
    }

    /* ---- mlkem-kem family ---- */
    for (int i = 0; i < 3; i++) {
        EVP_PKEY_CTX *ke = kk[i] ? EVP_PKEY_CTX_new_from_pkey(G, kk[i], NULL) : NULL;
        unsigned char ks[128];
        size_t cl = 3, sl2 = 3;
        printf("  %s\n", kn[i]);
        PROBE("mlkem-kem encapsulate before init", ke && EVP_PKEY_encapsulate(ke, kct, &cl, ks, &sl2) > 0);
        PROBE("mlkem-kem encapsulate nil lengths", ke && EVP_PKEY_encapsulate_init(ke, NULL) > 0 && EVP_PKEY_encapsulate(ke, NULL, NULL, NULL, NULL) > 0);
        PROBE("mlkem-kem encapsulate short buffers", ke && EVP_PKEY_encapsulate(ke, kct, &cl, ks, &sl2) > 0);
        sl2 = sizeof ks;
        PROBE("mlkem-kem decapsulate empty", ke && EVP_PKEY_decapsulate_init(ke, NULL) > 0 && EVP_PKEY_decapsulate(ke, ks, &sl2, kct, 0) > 0);
        PROBE("mlkem-kem decapsulate junk", ke && EVP_PKEY_decapsulate(ke, ks, &sl2, kct, sizeof kct) > 0);
        PROBE("mlkem-kem dup", (EVP_PKEY_CTX_free(ke ? EVP_PKEY_CTX_dup(ke) : NULL), 0));
        EVP_PKEY_CTX_free(ke);
        EVP_PKEY_free(kk[i]);
    }

    /* ---- rand family ---- */
    EVP_RAND *rnd = EVP_RAND_fetch(G, "CTR-DRBG", NULL);
    EVP_RAND_CTX *rc2 = EVP_RAND_CTX_new(rnd, NULL);
    unsigned char rb[16];
    PROBE("rand generate with real ctx", EVP_RAND_generate(rc2, rb, sizeof rb, 0, 0, NULL, 0));
    PROBE("rand generate nil buf nonzero len", EVP_RAND_generate(rc2, NULL, 8, 0, 0, NULL, 0));
    EVP_RAND_CTX_free(rc2);
    EVP_RAND_free(rnd);

    /* ---- provider family ---- */
    /* random_bytes has no public entry point; only get_params is probed. */
    OSSL_PROVIDER *prov = OSSL_PROVIDER_load(G, "gofips");
    OSSL_PARAM gp[2] = { OSSL_PARAM_construct_end() };
    PROBE("provider get_params empty", OSSL_PROVIDER_get_params(prov, gp));
    OSSL_PROVIDER_unload(prov);

    printf("PANICTEST: %d probes, host alive\n", steps);
    return 0;
}
