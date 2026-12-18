/***********************************************************************
 * Copyright (c) Pieter Wuille, Gregory Maxwell, Peter Dettman         *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_ECMULT_GEN_IMPL_H
#define SECP256K1_ECMULT_GEN_IMPL_H

#include "util.h"
#include "scalar.h"
#include "group.h"
#include "ecmult_gen.h"
#include "shake256_impl.h"
#include "precomputed_ecmult_gen.h"

static void secp256k1_ecmult_gen_context_build(secp256k1_ecmult_gen_context *ecmult_gen_ctx) {
    secp256k1_ecmult_gen_blind(ecmult_gen_ctx, NULL);
    ecmult_gen_ctx->built = 1;
}

static int secp256k1_ecmult_gen_context_is_built(const secp256k1_ecmult_gen_context *ecmult_gen_ctx) {
    return ecmult_gen_ctx->built;
}

static void secp256k1_ecmult_gen_context_clear(secp256k1_ecmult_gen_context *ecmult_gen_ctx) {
    ecmult_gen_ctx->built = 0;
    secp256k1_scalar_clear(&ecmult_gen_ctx->scalar_offset);
    secp256k1_ge_clear(&ecmult_gen_ctx->ge_offset);
    secp256k1_fe_clear(&ecmult_gen_ctx->proj_blind);
}

/* Compute scalar (2^COMB_BITS - 1) / 2 (mod n). */
static void secp256k1_ecmult_gen_scalar_diff(secp256k1_scalar *diff) {
    int i;
    secp256k1_scalar neghalf;
    secp256k1_scalar_half(&neghalf, &secp256k1_scalar_one);
    secp256k1_scalar_negate(&neghalf, &neghalf);

    *diff = secp256k1_scalar_one;
    for (i = 0; i < COMB_BITS - 1; ++i) {
        secp256k1_scalar_add(diff, diff, diff);
    }
    secp256k1_scalar_add(diff, diff, &neghalf);
}

static void secp256k1_ecmult_gen(const secp256k1_ecmult_gen_context *ecmult_gen_ctx, secp256k1_gej *r, const secp256k1_scalar *gn) {
    uint32_t comb_off;
    secp256k1_ge add;
    secp256k1_fe neg;
    secp256k1_ge_storage adds;
    secp256k1_scalar d;
    uint32_t recoded[(COMB_BITS + 31) >> 5];
    int first = 1, i;

    VERIFY_CHECK(ecmult_gen_ctx != NULL);
    SECP256K1_SCALAR_VERIFY(gn);
    memset(&adds, 0, sizeof(adds));
    memset(recoded, 0, sizeof(recoded));

    /* Compute d = gn + scalar_offset (mod n). */
    secp256k1_scalar_add(&d, &ecmult_gen_ctx->scalar_offset, gn);
    for (i = 0; i < 2 * P521_SC_WORDS && i < ((COMB_BITS + 31) >> 5); ++i) {
        recoded[i] = secp256k1_scalar_get_bits_limb32(&d, (unsigned int)(32 * i), 32);
    }
    secp256k1_scalar_clear(&d);

    comb_off = COMB_SPACING - 1;
    while (1) {
        uint32_t block;
        uint32_t bit_pos = comb_off;
        for (block = 0; block < COMB_BLOCKS; ++block) {
            uint32_t bits = 0, sign, abs, index, tooth;
            for (tooth = 0; tooth < COMB_TEETH; ++tooth) {
                uint32_t bitdata = secp256k1_rotr32(recoded[bit_pos >> 5], bit_pos & 0x1f);
                uint32_t volatile vmask = ~(1U << tooth);
                bits &= vmask;
                bits ^= bitdata << tooth;
                bit_pos += COMB_SPACING;
            }
            sign = (bits >> (COMB_TEETH - 1)) & 1;
            abs = (bits ^ ((uint32_t)0 - sign)) & (COMB_POINTS - 1);
            VERIFY_CHECK(sign == 0 || sign == 1);
            VERIFY_CHECK(abs < COMB_POINTS);

            for (index = 0; index < COMB_POINTS; ++index) {
                secp256k1_ge_storage_cmov(&adds, &p521_ecmult_gen_prec_table[block][index], index == abs);
            }

            secp256k1_ge_from_storage(&add, &adds);
            secp256k1_fe_negate(&neg, &add.y, 1);
            secp256k1_fe_cmov(&add.y, &neg, (int)sign);

            if (EXPECT(first, 0)) {
                secp256k1_gej_set_ge(r, &add);
                secp256k1_gej_rescale(r, &ecmult_gen_ctx->proj_blind);
                first = 0;
            } else {
                secp256k1_gej_add_ge(r, r, &add);
            }
        }
        if (comb_off-- == 0) break;
        secp256k1_gej_double(r, r);
    }

    secp256k1_gej_add_ge(r, r, &ecmult_gen_ctx->ge_offset);

    secp256k1_memclear_explicit(recoded, sizeof(recoded));
    secp256k1_memclear_explicit(&adds, sizeof(adds));
    secp256k1_ge_clear(&add);
    secp256k1_fe_clear(&neg);
}

/* Re-blind ecmult_gen_ctx using SHAKE256 (256-bit security).
 * If seed32 == NULL, resets to deterministic default blinding. */
static void secp256k1_ecmult_gen_blind(secp256k1_ecmult_gen_context *ecmult_gen_ctx, const unsigned char *seed32) {
    secp256k1_scalar b;
    secp256k1_scalar diff;
    secp256k1_gej gb;
    secp256k1_fe f;
    unsigned char nonce[66];
    unsigned char keydata[66];
    unsigned char blind_out[132];
    p521_shake256 st;
    static const unsigned char tag[16] = { 'p','5','2','1','/','g','e','n','_','b','l','i','n','d','/','1' };

    if (seed32 == NULL) {
        /* Unblinded deterministic initial state: proj_blind = 1, ge_offset = G, scalar_offset = diff - 1. */
        secp256k1_ge_set_xy(&ecmult_gen_ctx->ge_offset, &secp256k1_ge_const_g.x, &secp256k1_ge_const_g.y);
        secp256k1_ecmult_gen_scalar_diff(&diff);
        secp256k1_scalar_negate(&b, &secp256k1_scalar_one);
        secp256k1_scalar_add(&ecmult_gen_ctx->scalar_offset, &diff, &b);
        secp256k1_fe_set_int(&ecmult_gen_ctx->proj_blind, 1);
        secp256k1_scalar_clear(&b);
        secp256k1_scalar_clear(&diff);
        return;
    }

    /* Mix previous scalar_offset with seed32 via SHAKE256 -> 66B proj_blind || 66B scalar_blind. */
    secp256k1_scalar_get_b66(keydata, &ecmult_gen_ctx->scalar_offset);
    p521_shake256_initialize(&st);
    p521_shake256_write(&st, tag, sizeof(tag));
    p521_shake256_write(&st, keydata, sizeof(keydata));
    p521_shake256_write(&st, seed32, 32);
    p521_shake256_finalize(&st);
    p521_shake256_squeeze(&st, blind_out, sizeof(blind_out));
    p521_shake256_clear(&st);

    /* Nonzero projective blind f. */
    secp256k1_fe_set_bytes_mod(&f, blind_out);
    secp256k1_fe_cmov(&f, &secp256k1_fe_one, secp256k1_fe_normalizes_to_zero(&f));
    ecmult_gen_ctx->proj_blind = f;

    /* Nonzero scalar blind b (so ge_offset = b*G is never infinity). */
    memcpy(nonce, blind_out + 66, 66);
    secp256k1_scalar_set_b66_wide(&b, nonce);
    secp256k1_scalar_cmov(&b, &secp256k1_scalar_one, secp256k1_scalar_is_zero(&b));

    /* Compute ge_offset = b * G using current blinding, then install new offset. */
    secp256k1_ecmult_gen(ecmult_gen_ctx, &gb, &b);
    secp256k1_ge_set_gej(&ecmult_gen_ctx->ge_offset, &gb);
    secp256k1_ecmult_gen_scalar_diff(&diff);
    secp256k1_scalar_negate(&b, &b);
    secp256k1_scalar_add(&ecmult_gen_ctx->scalar_offset, &diff, &b);

    secp256k1_scalar_clear(&b);
    secp256k1_scalar_clear(&diff);
    secp256k1_gej_clear(&gb);
    secp256k1_fe_clear(&f);
    secp256k1_memclear_explicit(nonce, sizeof(nonce));
    secp256k1_memclear_explicit(keydata, sizeof(keydata));
    secp256k1_memclear_explicit(blind_out, sizeof(blind_out));
}

#endif /* SECP256K1_ECMULT_GEN_IMPL_H */
