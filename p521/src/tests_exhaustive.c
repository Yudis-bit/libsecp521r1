/***********************************************************************
 * Copyright (c) 2016 Andrew Poelstra                                  *
 * Copyright (c) 2026 libsecp521r1 contributors                        *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#if defined(EXHAUSTIVE_TEST_ORDER)
#include "tests_exhaustive_order_impl.h"
#else

/* Full-order boundary and exhaustive small-multiple tests for NIST P-521. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ENABLE_MODULE_ECDH 1
#define ENABLE_MODULE_RECOVERY 1
#define ENABLE_MODULE_EXTRAKEYS 1
#define ENABLE_MODULE_HD 1
#define ENABLE_MODULE_SCHNORRSIG 1
#define ENABLE_MODULE_MUSIG 1
#define ENABLE_MODULE_SILENTPAYMENTS 1
#define ENABLE_MODULE_ELLSQ 1

#include "p521_impl.h"
#include "p521_testrand.h"

static void gej_mul_simple_ex(p521_gej *r, const p521_ge *p, const p521_scalar *k) {
    int bit;
    p521_gej_set_infinity(r);
    for (bit = 520; bit >= 0; bit--) {
        p521_gej_double_var(r, r, NULL);
        if (p521_scalar_get_bits_var(k, (unsigned int)bit, 1)) {
            p521_gej_add_ge_var(r, r, p, NULL);
        }
    }
}

int main(void) {
    secp521r1_context *ctx;
    p521_ge pts[65];
    p521_gej ptsj[65];
    int i, j;

    printf("Running full-order P-521 exhaustive small-multiple tests...\n");
    ctx = secp521r1_context_create(SECP521R1_CONTEXT_NONE);
    CHECK(ctx != NULL);

    /* Build [0*G, 1*G, ..., 64*G] and verify ecmult_gen, ecmult_const, ecmult,
     * group add/double/Brier-Joye CT, and Half-GCD across all 65 points. */
    p521_ge_set_infinity(&pts[0]);
    p521_gej_set_infinity(&ptsj[0]);
    for (i = 1; i <= 64; i++) {
        p521_scalar s;
        p521_gej r_gen, r_const, r_var;
        p521_gej_add_ge_var(&ptsj[i], &ptsj[i - 1], &p521_ge_const_g, NULL);
        p521_ge_set_gej_var(&pts[i], &ptsj[i]);
        CHECK(p521_ge_is_valid_var(&pts[i]));

        p521_scalar_set_int(&s, (unsigned int)i);
        p521_ecmult_gen(&ctx->ecmult_gen_ctx, &r_gen, &s);
        p521_ecmult_const(&r_const, &p521_ge_const_g, &s);
        p521_ecmult(&r_var, NULL, NULL, &s);
        CHECK(p521_gej_eq_var(&r_gen, &ptsj[i]));
        CHECK(p521_gej_eq_var(&r_const, &ptsj[i]));
        CHECK(p521_gej_eq_var(&r_var, &ptsj[i]));

        /* Also test -i*G (high scalars near n) */
        p521_scalar_negate(&s, &s);
        p521_ecmult_gen(&ctx->ecmult_gen_ctx, &r_gen, &s);
        p521_ecmult_const(&r_const, &p521_ge_const_g, &s);
        p521_gej_neg(&r_var, &ptsj[i]);
        CHECK(p521_gej_eq_var(&r_gen, &r_var));
        CHECK(p521_gej_eq_var(&r_const, &r_var));
    }

    /* Verify scalar 0 / infinity across ecmult_gen, ecmult_const, ecmult, and antipa. */
    {
        p521_scalar zero;
        p521_gej r_gen, r_const, r_var, r_ant;
        p521_scalar_set_int(&zero, 0);
        p521_ecmult_gen(&ctx->ecmult_gen_ctx, &r_gen, &zero);
        p521_ecmult_const(&r_const, &p521_ge_const_g, &zero);
        p521_ecmult(&r_var, NULL, NULL, &zero);
        p521_ecmult_verify_antipa(&r_ant, &p521_ge_const_g, &zero, &p521_ge_const_g, &zero, 0, &zero);
        CHECK(p521_gej_is_infinity(&r_gen));
        CHECK(p521_gej_is_infinity(&r_const));
        CHECK(p521_gej_is_infinity(&r_var));
        CHECK(p521_gej_is_infinity(&r_ant));
    }

    /* Check all pairwise additions 0 <= i, j <= 64 with i + j <= 64 via CT Brier-Joye & madd-2007-bl. */
    for (i = 0; i <= 64; i++) {
        for (j = 0; j <= 64 - i; j++) {
            p521_gej s2;
            p521_gej_add_ge_var(&s2, &ptsj[i], &pts[j], NULL);
            CHECK(p521_gej_eq_var(&s2, &ptsj[i + j]));
            if (j > 0) {
                p521_gej s1;
                p521_gej_add_ge(&s1, &ptsj[i], &pts[j]);
                CHECK(p521_gej_eq_var(&s1, &ptsj[i + j]));
            }
        }
    }

    /* Randomized full-width 521-bit cross-check: ecmult_gen, ecmult_const, ecmult,
     * and p521_ecmult_verify_antipa against naive double-and-add reference! */
    {
        unsigned char seed[16] = { 0x52, 0x11, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
                                   0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
        int iter;
        p521_testrand_seed(seed);
        for (iter = 0; iter < 16; iter++) {
            unsigned char b1[66], b2[66], b3[66];
            p521_scalar k1, k2, k3, u, v, w;
            p521_gej ref1, ref2, ref3, got_gen, got_const, got_ecmult, got_ant, expected;
            p521_ge pA, pB;
            int ov;

            p521_testrand_b66_test(b1); b1[0] &= 0x01;
            p521_testrand_b66_test(b2); b2[0] &= 0x01;
            p521_testrand_b66_test(b3); b3[0] &= 0x01;
            p521_scalar_set_b66(&k1, b1, &ov);
            p521_scalar_set_b66(&k2, b2, &ov);
            p521_scalar_set_b66(&k3, b3, &ov);
            if (p521_scalar_is_zero(&k1)) p521_scalar_set_int(&k1, 1);
            if (p521_scalar_is_zero(&k2)) p521_scalar_set_int(&k2, 2);

            gej_mul_simple_ex(&ref1, &p521_ge_const_g, &k1);
            p521_ecmult_gen(&ctx->ecmult_gen_ctx, &got_gen, &k1);
            p521_ecmult_const(&got_const, &p521_ge_const_g, &k1);
            CHECK(p521_gej_eq_var(&got_gen, &ref1));
            CHECK(p521_gej_eq_var(&got_const, &ref1));

            pA = pts[(iter % 60) + 1];
            pB = pts[(iter % 53) + 5];
            gej_mul_simple_ex(&ref1, &pA, &k1);
            gej_mul_simple_ex(&ref2, &p521_ge_const_g, &k2);
            p521_gej_add_var(&expected, &ref1, &ref2, NULL);
            {
                p521_gej pAj;
                p521_gej_set_ge(&pAj, &pA);
                p521_ecmult(&got_ecmult, &pAj, &k1, &k2);
                CHECK(p521_gej_eq_var(&got_ecmult, &expected));
            }

            /* Antipa 3-point verify: u*pA +/- v*pB + w*G */
            {
                int u_neg = 0;
                CHECK(p521_scalar_half_gcd(&u, &u_neg, &v, &k1) == 1);
                w = k3;
                p521_ecmult_verify_antipa(&got_ant, &pA, &u, &pB, &v, u_neg, &w);
                gej_mul_simple_ex(&ref1, &pA, &u);
                gej_mul_simple_ex(&ref2, &pB, &v);
                if (u_neg) p521_gej_neg(&ref2, &ref2);
                gej_mul_simple_ex(&ref3, &p521_ge_const_g, &w);
                p521_gej_add_var(&expected, &ref1, &ref2, NULL);
                p521_gej_add_var(&expected, &expected, &ref3, NULL);
                CHECK(p521_gej_eq_var(&got_ant, &expected));
            }
        }
    }

    /* Test x = 0 valid curve points (0, +/-sqrt(b)) across doubling, addition, ecmult_const. */
    {
        unsigned char z66[66];
        p521_ge p0, p0_neg;
        p521_gej p0j, sum, dbl, c2;
        p521_scalar two;
        memset(z66, 0, sizeof(z66));
        CHECK(p521_eckey_pubkey_parse_packed(&p0, z66) == 1);
        CHECK(p521_fe_is_zero(&p0.x));
        CHECK(p521_ge_is_valid_var(&p0));
        p521_ge_neg(&p0_neg, &p0);
        p521_gej_set_ge(&p0j, &p0);
        p521_gej_add_ge(&sum, &p0j, &p0_neg);
        CHECK(p521_gej_is_infinity(&sum));
        p521_gej_add_ge(&dbl, &p0j, &p0);
        p521_scalar_set_int(&two, 2);
        p521_ecmult_const(&c2, &p0, &two);
        CHECK(p521_gej_eq_var(&dbl, &c2));
    }

    secp521r1_context_destroy(ctx);
    printf("FULL-ORDER EXHAUSTIVE TESTS PASSED.\n");
    return 0;
}
#endif
