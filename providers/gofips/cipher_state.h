/* The C half of an AES cipher context. Go keeps the key and the message state
 * behind handle and publishes here what the C side can answer by itself. */
#ifndef GOFIPS_CIPHER_STATE_H
#define GOFIPS_CIPHER_STATE_H

#include <stdint.h>

typedef struct {
    uint64_t handle; /* 0 until the first call that needs Go */
    int keylen;      /* bytes; fixed by the algorithm */
    int taglen;      /* the tag length to report */
    int done;        /* the message is complete: final has nothing left to do */
    int has_tag;     /* tag holds the tag of the message just encrypted */
    unsigned char tag[16];
} gofips_gcm_state;

typedef struct {
    uint64_t handle;
    int keylen;
    int ctr;   /* CTR; otherwise CBC */
    int ready; /* key and IV are set */
} gofips_aesmode_state;

#endif
