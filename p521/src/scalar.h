/***********************************************************************
 * Copyright (c) 2014 Pieter Wuille                                    *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_SCALAR_H
#define SECP256K1_SCALAR_H

#include "util.h"
#include "curves/secp521r1.h"

#if defined(EXHAUSTIVE_TEST_ORDER)
#include "scalar_low.h"
#else

/* A scalar modulo the secp521r1 group order n (521 bits, 9 x 64-bit words). */
typedef struct {
    uint64_t d[P521_SC_WORDS];
} secp256k1_scalar;

static const secp256k1_scalar secp256k1_scalar_one = {{1, 0, 0, 0, 0, 0, 0, 0, 0}};
static const secp256k1_scalar secp256k1_scalar_zero = {{0, 0, 0, 0, 0, 0, 0, 0, 0}};

#endif

static void secp256k1_scalar_clear(secp256k1_scalar *r);
static unsigned int secp256k1_scalar_get_bits_limb32(const secp256k1_scalar *a, unsigned int offset, unsigned int count);
static unsigned int secp256k1_scalar_get_bits_var(const secp256k1_scalar *a, unsigned int offset, unsigned int count);
static void secp256k1_scalar_set_b66(secp256k1_scalar *r, const unsigned char *bin, int *overflow);
static void secp256k1_scalar_set_b66_wide(secp256k1_scalar *r, const unsigned char *bin);
static int secp256k1_scalar_set_b66_seckey(secp256k1_scalar *r, const unsigned char *bin);
static void secp256k1_scalar_set_int(secp256k1_scalar *r, unsigned int v);
static void secp256k1_scalar_get_b66(unsigned char *bin, const secp256k1_scalar *a);
static int secp256k1_scalar_add(secp256k1_scalar *r, const secp256k1_scalar *a, const secp256k1_scalar *b);
static void secp256k1_scalar_cadd_bit(secp256k1_scalar *r, unsigned int bit, int flag);
static void secp256k1_scalar_mul(secp256k1_scalar *r, const secp256k1_scalar *a, const secp256k1_scalar *b);
static int secp256k1_scalar_shr_int(secp256k1_scalar *r, int n);
static void secp256k1_scalar_inverse(secp256k1_scalar *r, const secp256k1_scalar *a);
static void secp256k1_scalar_inverse_var(secp256k1_scalar *r, const secp256k1_scalar *a);
static void secp256k1_scalar_negate(secp256k1_scalar *r, const secp256k1_scalar *a);
static int secp256k1_scalar_is_zero(const secp256k1_scalar *a);
static int secp256k1_scalar_is_one(const secp256k1_scalar *a);
static int secp256k1_scalar_is_even(const secp256k1_scalar *a);
static int secp256k1_scalar_is_high(const secp256k1_scalar *a);
static int secp256k1_scalar_cond_negate(secp256k1_scalar *a, int flag);
static int secp256k1_scalar_eq(const secp256k1_scalar *a, const secp256k1_scalar *b);
static void secp256k1_scalar_cmov(secp256k1_scalar *r, const secp256k1_scalar *a, int flag);
static void secp256k1_scalar_half(secp256k1_scalar *r, const secp256k1_scalar *a);

/* 2D Antipa Half-GCD for fast P-521 Schnorr verification (variable time, public e).
 * Given nonzero e in [1, n-1], finds (u, u_neg, v) such that:
 *   0 < v < 2^261, 0 <= u < 2^261, and v * e == (u_neg ? -u : +u) (mod n).
 * Returns 1 on verified success, 0 to fall back to full-width verification. */
static int p521_scalar_half_gcd(secp256k1_scalar *u, int *u_neg, secp256k1_scalar *v, const secp256k1_scalar *e);

/* Split 521-bit scalar w into w = w0 + w1 * 2^261 with 0 <= w0 < 2^261, 0 <= w1 < 2^260. */
static void p521_scalar_split_g(secp256k1_scalar *w0, secp256k1_scalar *w1, const secp256k1_scalar *w);

#ifdef VERIFY
static void secp256k1_scalar_verify(const secp256k1_scalar *r);
#define SECP256K1_SCALAR_VERIFY(r) secp256k1_scalar_verify(r)
#else
#define SECP256K1_SCALAR_VERIFY(r) do { (void)(r); } while (0)
#endif

#endif /* SECP256K1_SCALAR_H */
