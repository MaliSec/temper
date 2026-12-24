/* dispatch_ed25519_mlkem.h: rows of dispatch.c's algorithm arrays whose tables
 * are in dispatch_ed25519_mlkem.c. */
#ifndef GOFIPS_DISPATCH_ED25519_MLKEM_H
#define GOFIPS_DISPATCH_ED25519_MLKEM_H

#include <openssl/core.h>

extern const OSSL_DISPATCH gofips_ed25519_keymgmt_dispatch[];
extern const OSSL_DISPATCH gofips_ed25519_sig_dispatch[];
extern const OSSL_DISPATCH gofips_ed25519ph_sig_dispatch[];
extern const OSSL_DISPATCH gofips_mlkem768_keymgmt_dispatch[];
extern const OSSL_DISPATCH gofips_mlkem1024_keymgmt_dispatch[];
extern const OSSL_DISPATCH gofips_p384mlkem1024_keymgmt_dispatch[];

/* the default provider's names */
#define GOFIPS_NAMES_ML_KEM_768 "ML-KEM-768:MLKEM768:id-alg-ml-kem-768:2.16.840.1.101.3.4.4.2"
#define GOFIPS_NAMES_ML_KEM_1024 "ML-KEM-1024:MLKEM1024:id-alg-ml-kem-1024:2.16.840.1.101.3.4.4.3"

#define GOFIPS_KEYMGMT_ED25519_MLKEM \
    {"ED25519:1.3.101.112", "provider=gofips,fips=yes", gofips_ed25519_keymgmt_dispatch, \
     "Ed25519 keys (Go Cryptographic Module v1.0.0, CMVP #5247)"}, \
    {GOFIPS_NAMES_ML_KEM_768, "provider=gofips,fips=yes", gofips_mlkem768_keymgmt_dispatch, \
     "ML-KEM-768 keys (Go Cryptographic Module v1.0.0, CMVP #5247)"}, \
    {GOFIPS_NAMES_ML_KEM_1024, "provider=gofips,fips=yes", gofips_mlkem1024_keymgmt_dispatch, \
     "ML-KEM-1024 keys (Go Cryptographic Module v1.0.0, CMVP #5247)"}, \
    {"SecP384r1MLKEM1024", "provider=gofips,fips=yes", gofips_p384mlkem1024_keymgmt_dispatch, \
     "P-384 and ML-KEM-1024 key shares, for TLS 1.3 (Go Cryptographic Module v1.0.0, CMVP #5247)"}

#define GOFIPS_SIG_ED25519 \
    {"ED25519:1.3.101.112", "provider=gofips,fips=yes", gofips_ed25519_sig_dispatch, \
     "Ed25519 and Ed25519ph signatures (Go Cryptographic Module v1.0.0, CMVP #5247)"}, \
    {"ED25519ph", "provider=gofips,fips=yes", gofips_ed25519ph_sig_dispatch, \
     "Ed25519ph signatures (Go Cryptographic Module v1.0.0, CMVP #5247)"}

#endif
