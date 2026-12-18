/***********************************************************************
 * Copyright (c) 2013-2015 Pieter Wuille                               *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP521R1_MODULE_RECOVERY_MAIN_H
#define SECP521R1_MODULE_RECOVERY_MAIN_H

#include "../../../include/secp521r1_recovery.h"

static void secp521r1_ecdsa_recoverable_signature_load(const secp521r1_context *ctx, secp256k1_scalar *r, secp256k1_scalar *s, int *recid, const secp521r1_ecdsa_recoverable_signature *sig) {
    (void)ctx;
    secp256k1_scalar_set_b66(r, sig->data, NULL);
    secp256k1_scalar_set_b66(s, sig->data + 66, NULL);
    *recid = sig->data[132];
}

static void secp521r1_ecdsa_recoverable_signature_save(secp521r1_ecdsa_recoverable_signature *sig, const secp256k1_scalar *r, const secp256k1_scalar *s, int recid) {
    secp256k1_scalar_get_b66(sig->data, r);
    secp256k1_scalar_get_b66(sig->data + 66, s);
    sig->data[132] = (unsigned char)recid;
}

int secp521r1_ecdsa_recoverable_signature_parse_compact(const secp521r1_context *ctx, secp521r1_ecdsa_recoverable_signature *sig, const unsigned char *input132, int recid) {
    secp256k1_scalar r, s;
    int ret = 1;
    int overflow = 0;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sig != NULL);
    ARG_CHECK(input132 != NULL);
    ARG_CHECK(recid >= 0 && recid <= 3);

    secp256k1_scalar_set_b66(&r, input132, &overflow);
    ret &= !overflow;
    secp256k1_scalar_set_b66(&s, input132 + 66, &overflow);
    ret &= !overflow;
    if (ret) {
        secp521r1_ecdsa_recoverable_signature_save(sig, &r, &s, recid);
    } else {
        memset(sig, 0, sizeof(*sig));
    }
    return ret;
}

int secp521r1_ecdsa_recoverable_signature_serialize_compact(const secp521r1_context *ctx, unsigned char *output132, int *recid, const secp521r1_ecdsa_recoverable_signature *sig) {
    secp256k1_scalar r, s;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(output132 != NULL);
    ARG_CHECK(sig != NULL);
    ARG_CHECK(recid != NULL);

    secp521r1_ecdsa_recoverable_signature_load(ctx, &r, &s, recid, sig);
    secp256k1_scalar_get_b66(output132, &r);
    secp256k1_scalar_get_b66(output132 + 66, &s);
    return 1;
}

int secp521r1_ecdsa_recoverable_signature_convert(const secp521r1_context *ctx, secp521r1_ecdsa_signature *sig, const secp521r1_ecdsa_recoverable_signature *sigin) {
    secp256k1_scalar r, s;
    int recid;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sig != NULL);
    ARG_CHECK(sigin != NULL);

    secp521r1_ecdsa_recoverable_signature_load(ctx, &r, &s, &recid, sigin);
    secp521r1_ecdsa_signature_save(sig, &r, &s);
    return 1;
}

static int secp521r1_ecdsa_sig_recover(const secp256k1_scalar *sigr, const secp256k1_scalar *sigs, secp256k1_ge *pubkey, const secp256k1_scalar *message, int recid) {
    unsigned char brx[66];
    secp256k1_fe fx;
    secp256k1_ge x;
    secp256k1_gej xj, qj;
    secp256k1_scalar rn, u1, u2;

    if (secp256k1_scalar_is_zero(sigr) || secp256k1_scalar_is_zero(sigs)) {
        return 0;
    }

    secp256k1_scalar_get_b66(brx, sigr);
    if (!secp256k1_fe_set_bytes_limit(&fx, brx)) {
        return 0;
    }
    if (recid & 2) {
        if (secp256k1_fe_cmp_var(&fx, &p521_ecdsa_const_p_minus_order) >= 0) {
            return 0;
        }
        secp256k1_fe_add(&fx, &p521_ecdsa_const_order_as_fe);
    }
    if (!secp256k1_ge_set_xo_var(&x, &fx, recid & 1)) {
        return 0;
    }
    secp256k1_gej_set_ge(&xj, &x);
    secp256k1_scalar_inverse_var(&rn, sigr);
    secp256k1_scalar_mul(&u1, &rn, message);
    secp256k1_scalar_negate(&u1, &u1);
    secp256k1_scalar_mul(&u2, &rn, sigs);
    secp256k1_ecmult(&qj, &xj, &u2, &u1);
    secp256k1_ge_set_gej_var(pubkey, &qj);
    return !secp256k1_gej_is_infinity(&qj);
}

int secp521r1_ecdsa_sign_recoverable(const secp521r1_context *ctx, secp521r1_ecdsa_recoverable_signature *signature, const unsigned char *msghash64, const unsigned char *seckey66, secp521r1_nonce_function noncefp, const void *noncedata) {
    secp256k1_scalar r, s;
    int ret, recid = 0;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(msghash64 != NULL);
    ARG_CHECK(signature != NULL);
    ARG_CHECK(seckey66 != NULL);

    ret = secp521r1_ecdsa_sign_inner(ctx, &r, &s, &recid, msghash64, seckey66, noncefp, noncedata);
    secp521r1_ecdsa_recoverable_signature_save(signature, &r, &s, recid);
    if (!ret) {
        memset(signature, 0, sizeof(*signature));
    }
    secp256k1_scalar_clear(&r);
    secp256k1_scalar_clear(&s);
    return ret;
}

int secp521r1_ecdsa_recover(const secp521r1_context *ctx, secp521r1_pubkey *pubkey, const secp521r1_ecdsa_recoverable_signature *signature, const unsigned char *msghash64) {
    secp256k1_ge q;
    secp256k1_scalar r, s, m;
    int recid;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(msghash64 != NULL);
    ARG_CHECK(signature != NULL);
    ARG_CHECK(pubkey != NULL);
    memset(pubkey, 0, sizeof(*pubkey));

    secp521r1_ecdsa_recoverable_signature_load(ctx, &r, &s, &recid, signature);
    ARG_CHECK(recid >= 0 && recid <= 3);
    p521_msghash64_to_scalar(&m, msghash64);
    if (secp521r1_ecdsa_sig_recover(&r, &s, &q, &m, recid)) {
        secp521r1_pubkey_save(pubkey, &q);
        return 1;
    } else {
        memset(pubkey, 0, sizeof(*pubkey));
        return 0;
    }
}

#endif /* SECP521R1_MODULE_RECOVERY_MAIN_H */
