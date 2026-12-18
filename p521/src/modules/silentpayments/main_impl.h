/***********************************************************************
 * Copyright (c) 2024-2026 The Bitcoin Core developers                 *
 * Copyright (c) 2026 libsecp521r1 contributors                        *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef P521_MODULE_SILENTPAYMENTS_MAIN_H
#define P521_MODULE_SILENTPAYMENTS_MAIN_H

#include "../../../include/secp521r1_silentpayments.h"

static const unsigned char p521_sp_prevouts_summary_magic[4] = { 0x52, 0x10, 0xd3, 0x5e };
static const unsigned char p521_sp_label_magic[4] = { 0x52, 0x10, 0x44, 0xba };

/* Decode 132 bytes as (x, y) strictly in [0, p-1] without triggering VERIFY_CHECK. */
static int p521_sp_ge_from_bytes_checked(secp256k1_ge *r, const unsigned char *buf) {
    if (!secp256k1_fe_set_bytes_limit(&r->x, buf)) {
        return 0;
    }
    if (!secp256k1_fe_set_bytes_limit(&r->y, buf + 66)) {
        return 0;
    }
    r->infinity = 0;
    return 1;
}

static int p521_sp_recipient_sort_cmp(const void *pk1, const void *pk2, void *ctx) {
    const secp521r1_silentpayments_recipient *r1 = *(const secp521r1_silentpayments_recipient * const *)pk1;
    const secp521r1_silentpayments_recipient *r2 = *(const secp521r1_silentpayments_recipient * const *)pk2;
    const int ret = secp521r1_ec_pubkey_cmp((const secp521r1_context *)ctx, &r1->scan_pubkey, &r2->scan_pubkey);
    if (ret != 0) {
        return ret;
    }
    return (r1->index > r2->index) - (r1->index < r2->index);
}

static void p521_sp_recipient_sort(const secp521r1_context *ctx, const secp521r1_silentpayments_recipient **recipients, size_t n_recipients) {
#if defined(_MSC_VER) && (_MSC_VER < 1933)
#pragma warning(push)
#pragma warning(disable: 4090)
#endif
    secp256k1_hsort(recipients, n_recipients, sizeof(*recipients), p521_sp_recipient_sort_cmp, (void *)ctx);
#if defined(_MSC_VER) && (_MSC_VER < 1933)
#pragma warning(pop)
#endif
}

/** Callers must ensure that pubkey_sum is not the point at infinity. */
static int p521_sp_calculate_input_hash_scalar(secp256k1_scalar *input_hash_scalar, const unsigned char *outpoint_smallest36, secp256k1_ge *pubkey_sum) {
    unsigned char pubkey_sum_ser[66];
    unsigned char input_hash[66];
    p521_shake256 st;
    int overflow;

    p521_eckey_pubkey_serialize_packed(pubkey_sum, pubkey_sum_ser);
    p521_shake256_v4_init(&st, "sp/inputs", 9, 66);
    p521_shake256_v4_write_frame(&st, outpoint_smallest36, 36);
    p521_shake256_v4_write_frame(&st, pubkey_sum_ser, 66);
    p521_shake256_v4_finish(&st, input_hash, 66);
    input_hash[0] &= 0x01;

    /* Reject 0 or >= n (probability < 2^-260). */
    secp256k1_scalar_set_b66(input_hash_scalar, input_hash, &overflow);
    return (int)(!secp256k1_scalar_is_zero(input_hash_scalar)) & (int)(!overflow);
}

/** Compute packed66 ECDH shared secret in constant time. */
static void p521_sp_create_shared_secret(unsigned char *shared_secret66, const secp256k1_ge *public_component, const secp256k1_scalar *secret_component) {
    secp256k1_gej ss_j;
    secp256k1_ge ss;

    VERIFY_CHECK(!secp256k1_ge_is_infinity(public_component));
    VERIFY_CHECK(!secp256k1_scalar_is_zero(secret_component));

    secp256k1_ecmult_const(&ss_j, public_component, secret_component);
    secp256k1_ge_set_gej(&ss, &ss_j);

    /* Constant-time packed66 serialization: bit 7 of byte 0 = y-parity,
     * bits 6..1 = 0, bit 0 = x[520]. */
    secp256k1_fe_normalize(&ss.x);
    secp256k1_fe_normalize(&ss.y);
    secp256k1_fe_get_bytes(shared_secret66, &ss.x);
    shared_secret66[0] |= (unsigned char)(secp256k1_fe_is_odd(&ss.y) << 7);

    secp256k1_ge_clear(&ss);
    secp256k1_gej_clear(&ss_j);
}

static int p521_sp_create_output_tweak(const secp521r1_context *ctx, secp256k1_scalar *t_k_scalar, const unsigned char *shared_secret66, uint32_t k) {
    unsigned char hash_ser[66];
    unsigned char k_serialized[4];
    p521_shake256 st;
    int overflow;

    secp256k1_write_be32(k_serialized, k);
    p521_shake256_v4_init(&st, "sp/sharedsecret", 15, 66);
    p521_shake256_v4_write_frame(&st, shared_secret66, 66);
    p521_shake256_v4_write_frame(&st, k_serialized, sizeof(k_serialized));
    p521_shake256_v4_finish(&st, hash_ser, 66);
    hash_ser[0] &= 0x01;

    /* Declassify hash_ser (t_k) because it is immediately consumed by
     * variable-time secp256k1_eckey_pubkey_tweak_add. */
    secp521r1_declassify(ctx, hash_ser, sizeof(hash_ser));

    secp256k1_scalar_set_b66(t_k_scalar, hash_ser, &overflow);
    secp256k1_memclear_explicit(hash_ser, sizeof(hash_ser));
    return (int)(!secp256k1_scalar_is_zero(t_k_scalar)) & (int)(!overflow);
}

static int p521_sp_create_output_pubkey(const secp521r1_context *ctx, secp521r1_pubkey *output_pubkey, const unsigned char *shared_secret66, const secp521r1_pubkey *spend_pubkey, uint32_t k) {
    secp256k1_ge output_ge;
    secp256k1_scalar t_k_scalar;

    if (!p521_sp_create_output_tweak(ctx, &t_k_scalar, shared_secret66, k)) {
        secp256k1_scalar_clear(&t_k_scalar);
        return 0;
    }
    if (!secp521r1_pubkey_load(ctx, &output_ge, spend_pubkey)) {
        secp256k1_scalar_clear(&t_k_scalar);
        secp256k1_ge_clear(&output_ge);
        return 0;
    }
    if (!secp256k1_eckey_pubkey_tweak_add(&output_ge, &t_k_scalar)) {
        secp256k1_scalar_clear(&t_k_scalar);
        secp256k1_ge_clear(&output_ge);
        return 0;
    }
    secp521r1_pubkey_save(output_pubkey, &output_ge);
    secp256k1_scalar_clear(&t_k_scalar);
    secp256k1_ge_clear(&output_ge);
    return 1;
}

static void p521_sp_clear_generated_outputs(secp521r1_pubkey **generated_outputs, size_t n_recipients) {
    size_t i;
    for (i = 0; i < n_recipients; i++) {
        memset(generated_outputs[i], 0, sizeof(*generated_outputs[i]));
    }
}

static void p521_sp_recipient_restore_order(const secp521r1_silentpayments_recipient **recipients, size_t n_recipients) {
    size_t i;
    for (i = 0; i < n_recipients; i++) {
        while (recipients[i]->index != i) {
            size_t target = recipients[i]->index;
            const secp521r1_silentpayments_recipient *tmp;
            VERIFY_CHECK(target < n_recipients);
            tmp = recipients[target];
            recipients[target] = recipients[i];
            recipients[i] = tmp;
        }
    }
}

int secp521r1_silentpayments_sender_create_outputs(
    const secp521r1_context *ctx,
    secp521r1_pubkey **generated_outputs,
    const secp521r1_silentpayments_recipient **recipients,
    size_t n_recipients,
    const unsigned char *outpoint_smallest36,
    const secp521r1_keypair * const *keypairs,
    size_t n_keypairs,
    const unsigned char * const *seckeys,
    size_t n_seckeys
) {
    size_t i;
    uint32_t k;
    secp256k1_scalar seckey_sum_scalar, addend, input_hash_scalar;
    secp256k1_ge prevouts_pubkey_sum_ge, tmp_ge;
    unsigned char shared_secret[66];
    secp521r1_pubkey current_scan_pubkey;
    int ret, sum_is_zero;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(generated_outputs != NULL);
    ARG_CHECK(recipients != NULL);
    ARG_CHECK(n_recipients > 0);
    for (i = 0; i < n_recipients; i++) {
        ARG_CHECK(generated_outputs[i] != NULL);
        memset(generated_outputs[i], 0, sizeof(*generated_outputs[i]));
    }
    ARG_CHECK(outpoint_smallest36 != NULL);
    ARG_CHECK((n_seckeys > 0) || (n_keypairs > 0));
    if (n_keypairs > 0) {
        ARG_CHECK(keypairs != NULL);
        for (i = 0; i < n_keypairs; i++) {
            ARG_CHECK(keypairs[i] != NULL);
        }
    }
    if (n_seckeys > 0) {
        ARG_CHECK(seckeys != NULL);
        for (i = 0; i < n_seckeys; i++) {
            ARG_CHECK(seckeys[i] != NULL);
        }
    }
    for (i = 0; i < n_recipients; i++) {
        ARG_CHECK(recipients[i] != NULL);
        ARG_CHECK(recipients[i]->index == i);
        if (!secp521r1_pubkey_load(ctx, &tmp_ge, &recipients[i]->scan_pubkey)) {
            return 0;
        }
        if (!secp521r1_pubkey_load(ctx, &tmp_ge, &recipients[i]->spend_pubkey)) {
            return 0;
        }
    }

    seckey_sum_scalar = secp256k1_scalar_zero;
    for (i = 0; i < n_seckeys; i++) {
        ret = secp256k1_scalar_set_b66_seckey(&addend, seckeys[i]);
        secp521r1_declassify(ctx, &ret, sizeof(ret));
        if (!ret) {
            secp256k1_scalar_clear(&addend);
            secp256k1_scalar_clear(&seckey_sum_scalar);
            return 0;
        }
        secp256k1_scalar_add(&seckey_sum_scalar, &seckey_sum_scalar, &addend);
    }
    for (i = 0; i < n_keypairs; i++) {
        secp256k1_ge addend_point;
        ret = secp521r1_keypair_load(ctx, &addend, &addend_point, keypairs[i]);
        secp521r1_declassify(ctx, &ret, sizeof(ret));
        if (!ret) {
            secp256k1_scalar_clear(&addend);
            secp256k1_scalar_clear(&seckey_sum_scalar);
            return 0;
        }
        secp256k1_scalar_add(&seckey_sum_scalar, &seckey_sum_scalar, &addend);
    }

    sum_is_zero = secp256k1_scalar_is_zero(&seckey_sum_scalar);
    secp521r1_declassify(ctx, &sum_is_zero, sizeof(sum_is_zero));
    secp256k1_scalar_clear(&addend);
    if (sum_is_zero) {
        secp256k1_scalar_clear(&seckey_sum_scalar);
        return 0;
    }

    {
        secp256k1_gej sum_gej;
        secp256k1_ecmult_gen(&ctx->ecmult_gen_ctx, &sum_gej, &seckey_sum_scalar);
        secp256k1_ge_set_gej(&prevouts_pubkey_sum_ge, &sum_gej);
        secp256k1_gej_clear(&sum_gej);
    }
    secp521r1_declassify(ctx, &prevouts_pubkey_sum_ge, sizeof(prevouts_pubkey_sum_ge));

    if (!p521_sp_calculate_input_hash_scalar(&input_hash_scalar, outpoint_smallest36, &prevouts_pubkey_sum_ge)) {
        secp256k1_scalar_clear(&seckey_sum_scalar);
        return 0;
    }
    secp256k1_scalar_mul(&seckey_sum_scalar, &seckey_sum_scalar, &input_hash_scalar);

    p521_sp_recipient_sort(ctx, recipients, n_recipients);
    current_scan_pubkey = recipients[0]->scan_pubkey;
    k = 0;
    for (i = 0; i < n_recipients; i++) {
        if ((i == 0) || (secp521r1_ec_pubkey_cmp(ctx, &current_scan_pubkey, &recipients[i]->scan_pubkey) != 0)) {
            secp256k1_ge pk;
            if (!secp521r1_pubkey_load(ctx, &pk, &recipients[i]->scan_pubkey)) {
                secp256k1_scalar_clear(&seckey_sum_scalar);
                secp256k1_memclear_explicit(shared_secret, sizeof(shared_secret));
                p521_sp_recipient_restore_order(recipients, n_recipients);
                p521_sp_clear_generated_outputs(generated_outputs, n_recipients);
                return 0;
            }
            p521_sp_create_shared_secret(shared_secret, &pk, &seckey_sum_scalar);
            k = 0;
        }
        if (k >= SECP521R1_SILENTPAYMENTS_RECIPIENT_GROUP_LIMIT) {
            secp256k1_scalar_clear(&seckey_sum_scalar);
            secp256k1_memclear_explicit(shared_secret, sizeof(shared_secret));
            p521_sp_recipient_restore_order(recipients, n_recipients);
            p521_sp_clear_generated_outputs(generated_outputs, n_recipients);
            return 0;
        }
        if (!p521_sp_create_output_pubkey(ctx, generated_outputs[recipients[i]->index], shared_secret, &recipients[i]->spend_pubkey, k)) {
            secp256k1_scalar_clear(&seckey_sum_scalar);
            secp256k1_memclear_explicit(shared_secret, sizeof(shared_secret));
            p521_sp_recipient_restore_order(recipients, n_recipients);
            p521_sp_clear_generated_outputs(generated_outputs, n_recipients);
            return 0;
        }
        current_scan_pubkey = recipients[i]->scan_pubkey;
        k++;
    }
    p521_sp_recipient_restore_order(recipients, n_recipients);
    secp256k1_scalar_clear(&seckey_sum_scalar);
    secp256k1_memclear_explicit(shared_secret, sizeof(shared_secret));
    return 1;
}

static void p521_sp_label_save(secp521r1_silentpayments_label *label, const secp256k1_ge *ge) {
    STATIC_ASSERT(sizeof(label->data) == 4 + 132);
    memcpy(&label->data[0], p521_sp_label_magic, 4);
    secp256k1_ge_to_bytes(label->data + 4, ge);
}

static int p521_sp_label_load(const secp521r1_context *ctx, secp256k1_ge *ge, const secp521r1_silentpayments_label *label) {
    STATIC_ASSERT(sizeof(label->data) == 4 + 132);
    ARG_CHECK(memcmp(&label->data[0], p521_sp_label_magic, 4) == 0);
    ARG_CHECK(p521_sp_ge_from_bytes_checked(ge, label->data + 4));
    /* Note: on P-521, x == 0 IS a valid curve point, whereas y == 0 is never on curve. */
    ARG_CHECK(!secp256k1_fe_is_zero(&ge->y));
    ARG_CHECK(secp256k1_ge_is_valid_var(ge));
    return 1;
}

int secp521r1_silentpayments_recipient_label_parse(const secp521r1_context *ctx, secp521r1_silentpayments_label *label, const unsigned char *in66) {
    secp256k1_ge ge;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(label != NULL);
    memset(label, 0, sizeof(*label));
    ARG_CHECK(in66 != NULL);

    if (!secp256k1_eckey_pubkey_parse(&ge, in66, 66)) {
        return 0;
    }

    p521_sp_label_save(label, &ge);
    return 1;
}

int secp521r1_silentpayments_recipient_label_serialize(const secp521r1_context *ctx, unsigned char *out66, const secp521r1_silentpayments_label *label) {
    secp256k1_ge ge;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out66 != NULL);
    memset(out66, 0, 66);
    ARG_CHECK(label != NULL);

    if (!p521_sp_label_load(ctx, &ge, label)) {
        return 0;
    }
    p521_eckey_pubkey_serialize_packed(&ge, out66);
    return 1;
}

int secp521r1_silentpayments_recipient_label_create(const secp521r1_context *ctx, secp521r1_silentpayments_label *label, unsigned char *label_tweak66, const unsigned char *scan_key66, uint32_t m) {
    unsigned char m_serialized[4];
    p521_shake256 st;
    secp256k1_ge label_ge;
    secp256k1_scalar label_tweak_scalar;
    int ret;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(label != NULL);
    memset(label, 0, sizeof(*label));
    ARG_CHECK(label_tweak66 != NULL);
    memset(label_tweak66, 0, 66);
    ARG_CHECK(secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(scan_key66 != NULL);

    ret = secp521r1_ec_seckey_verify(ctx, scan_key66);

    secp256k1_write_be32(m_serialized, m);
    p521_shake256_v4_init(&st, "sp/label", 8, 66);
    p521_shake256_v4_write_frame(&st, scan_key66, 66);
    p521_shake256_v4_write_frame(&st, m_serialized, sizeof(m_serialized));
    p521_shake256_v4_finish(&st, label_tweak66, 66);
    label_tweak66[0] &= 0x01;

    ret &= secp521r1_ec_pubkey_create_helper(&ctx->ecmult_gen_ctx, &label_tweak_scalar, &label_ge, label_tweak66);
    p521_sp_label_save(label, &label_ge);
    secp256k1_memczero(label, sizeof(*label), !ret);
    secp256k1_memczero(label_tweak66, 66, !ret);

    secp256k1_scalar_clear(&label_tweak_scalar);
    secp256k1_ge_clear(&label_ge);
    secp256k1_memclear_explicit(m_serialized, sizeof(m_serialized));

    secp521r1_declassify(ctx, label, sizeof(*label));
    secp521r1_declassify(ctx, &ret, sizeof(ret));
    return ret;
}

int secp521r1_silentpayments_recipient_create_labeled_spend_pubkey(const secp521r1_context *ctx, secp521r1_pubkey *labeled_spend_pubkey, const secp521r1_pubkey *unlabeled_spend_pubkey, const secp521r1_silentpayments_label *label) {
    secp256k1_ge labeled_spend_pubkey_ge, label_addend;
    secp256k1_gej result_gej;
    secp256k1_ge result_ge;
    int ret;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(labeled_spend_pubkey != NULL);
    memset(labeled_spend_pubkey, 0, sizeof(*labeled_spend_pubkey));
    ARG_CHECK(unlabeled_spend_pubkey != NULL);
    ARG_CHECK(label != NULL);

    ret = secp521r1_pubkey_load(ctx, &labeled_spend_pubkey_ge, unlabeled_spend_pubkey);
    ret &= p521_sp_label_load(ctx, &label_addend, label);
    if (!ret) {
        return 0;
    }
    secp256k1_gej_set_ge(&result_gej, &labeled_spend_pubkey_ge);
    secp256k1_gej_add_ge_var(&result_gej, &result_gej, &label_addend, NULL);
    if (secp256k1_gej_is_infinity(&result_gej)) {
        return 0;
    }

    secp256k1_ge_set_gej_var(&result_ge, &result_gej);
    secp521r1_pubkey_save(labeled_spend_pubkey, &result_ge);

    return 1;
}

/* Prevouts summary layout (203 bytes):
 *   [magic: 4][reserved_combined: 1][prevouts_pubkey_sum: 132][input_hash: 66]
 */
int secp521r1_silentpayments_recipient_prevouts_summary_create(
    const secp521r1_context *ctx,
    secp521r1_silentpayments_prevouts_summary *prevouts_summary,
    const unsigned char *outpoint_smallest36,
    const secp521r1_pubkey * const *pubkeys,
    size_t n_pubkeys
) {
    size_t i;
    secp256k1_ge prevouts_pubkey_sum_ge, addend;
    secp256k1_gej prevouts_pubkey_sum_gej;
    secp256k1_scalar input_hash_scalar;

    STATIC_ASSERT(sizeof(prevouts_summary->data) == 4 + 1 + 132 + 66);

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(prevouts_summary != NULL);
    memset(prevouts_summary, 0, sizeof(*prevouts_summary));
    ARG_CHECK(outpoint_smallest36 != NULL);
    if (n_pubkeys > 0) {
        ARG_CHECK(pubkeys != NULL);
        for (i = 0; i < n_pubkeys; i++) {
            ARG_CHECK(pubkeys[i] != NULL);
        }
    }

    secp256k1_gej_set_infinity(&prevouts_pubkey_sum_gej);
    for (i = 0; i < n_pubkeys; i++) {
        if (!secp521r1_pubkey_load(ctx, &addend, pubkeys[i])) {
            return 0;
        }
        secp256k1_gej_add_ge_var(&prevouts_pubkey_sum_gej, &prevouts_pubkey_sum_gej, &addend, NULL);
    }
    if (secp256k1_gej_is_infinity(&prevouts_pubkey_sum_gej)) {
        return 0;
    }
    secp256k1_ge_set_gej_var(&prevouts_pubkey_sum_ge, &prevouts_pubkey_sum_gej);

    if (!p521_sp_calculate_input_hash_scalar(&input_hash_scalar, outpoint_smallest36, &prevouts_pubkey_sum_ge)) {
        return 0;
    }
    memcpy(&prevouts_summary->data[0], p521_sp_prevouts_summary_magic, 4);
    prevouts_summary->data[4] = 0;
    secp256k1_ge_to_bytes(&prevouts_summary->data[5], &prevouts_pubkey_sum_ge);
    secp256k1_scalar_get_b66(&prevouts_summary->data[5 + 132], &input_hash_scalar);
    return 1;
}

enum { P521_SP_LABEL_BATCH_SIZE = 8 };

static size_t p521_sp_check_label_batch(
    secp256k1_ge *label_ge,
    const unsigned char **label_tweak,
    const secp256k1_gej *label_candidates_gej,
    size_t n_batch,
    size_t j_start,
    secp521r1_silentpayments_label_lookup label_lookup,
    const void *label_context
) {
    secp256k1_ge label_candidates_ge[P521_SP_LABEL_BATCH_SIZE];
    unsigned char label_ser[66];
    size_t i, j, found = SIZE_MAX;

    VERIFY_CHECK(n_batch > 0 && n_batch <= P521_SP_LABEL_BATCH_SIZE);
    *label_tweak = NULL;
    secp256k1_ge_set_all_gej_var(label_candidates_ge, label_candidates_gej, n_batch);
    for (i = 0; i < n_batch; i++) {
        VERIFY_CHECK(!secp256k1_ge_is_infinity(&label_candidates_ge[i]));
        p521_eckey_pubkey_serialize_packed(&label_candidates_ge[i], label_ser);
        *label_tweak = label_lookup(label_ser, label_context);
        if (*label_tweak != NULL) {
            *label_ge = label_candidates_ge[i];
            found = j_start + i;
            break;
        }
    }
    secp256k1_memclear_explicit(label_ser, sizeof(label_ser));
    for (j = 0; j < n_batch; j++) {
        secp256k1_ge_clear(&label_candidates_ge[j]);
    }
    return found;
}

static void p521_sp_scan_iter_clear(
    secp256k1_scalar *t_k_scalar,
    secp521r1_pubkey *unlabeled_output_pk,
    secp256k1_ge *unlabeled_output_ge,
    secp256k1_ge *unlabeled_output_negated_ge,
    secp256k1_ge *label_ge,
    secp256k1_gej label_candidates_gej[P521_SP_LABEL_BATCH_SIZE]
) {
    size_t i;
    secp256k1_scalar_clear(t_k_scalar);
    secp256k1_memclear_explicit(unlabeled_output_pk, sizeof(*unlabeled_output_pk));
    secp256k1_ge_clear(unlabeled_output_ge);
    secp256k1_ge_clear(unlabeled_output_negated_ge);
    secp256k1_ge_clear(label_ge);
    for (i = 0; i < P521_SP_LABEL_BATCH_SIZE; i++) {
        secp256k1_gej_clear(&label_candidates_gej[i]);
    }
}

static void p521_sp_clear_found_outputs(secp521r1_silentpayments_found_output **found_outputs, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) {
        secp256k1_memclear_explicit(found_outputs[i], sizeof(*found_outputs[i]));
    }
}

int secp521r1_silentpayments_recipient_scan_outputs(
    const secp521r1_context *ctx,
    secp521r1_silentpayments_found_output **found_outputs,
    uint32_t *n_found_outputs,
    const secp521r1_pubkey * const *tx_outputs,
    size_t n_tx_outputs,
    const unsigned char *scan_key66,
    const secp521r1_silentpayments_prevouts_summary *prevouts_summary,
    const secp521r1_pubkey *unlabeled_spend_pubkey,
    secp521r1_silentpayments_label_lookup label_lookup,
    const void *label_context
) {
    secp256k1_scalar scan_key_scalar, input_hash_scalar;
    secp256k1_ge unlabeled_spend_pubkey_ge, prevouts_pubkey_sum_ge, tx_output_ge;
    unsigned char shared_secret[66];
    uint32_t k, k_max;
    size_t i, found_idx;
    int valid_scan_key, valid_input_hash, ret;

    STATIC_ASSERT(sizeof(prevouts_summary->data) == 4 + 1 + 132 + 66);

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(n_found_outputs != NULL);
    *n_found_outputs = 0;
    if (n_tx_outputs > 0) {
        ARG_CHECK(found_outputs != NULL);
        ARG_CHECK(tx_outputs != NULL);
        for (i = 0; i < n_tx_outputs; i++) {
            ARG_CHECK(found_outputs[i] != NULL);
            memset(found_outputs[i], 0, sizeof(*found_outputs[i]));
        }
        for (i = 0; i < n_tx_outputs; i++) {
            ARG_CHECK(tx_outputs[i] != NULL);
            if (!secp521r1_pubkey_load(ctx, &tx_output_ge, tx_outputs[i])) {
                return 0;
            }
        }
    }
    ARG_CHECK(scan_key66 != NULL);
    ARG_CHECK(prevouts_summary != NULL);
    ARG_CHECK(unlabeled_spend_pubkey != NULL);
    if (label_context != NULL) {
        ARG_CHECK(label_lookup != NULL);
    }
    if (n_tx_outputs == 0) {
        return 0;
    }

    /* Validate serialized prevouts_summary bytes as untrusted data (return 0
     * instead of aborting via illegal_callback). P-521 has cofactor 1 and
     * y == 0 is never on curve, so checking !fe_is_zero(&y) && is_valid_var
     * guarantees membership in the prime-order group and blocks invalid-curve
     * attacks even for x == 0 points. */
    if (memcmp(&prevouts_summary->data[0], p521_sp_prevouts_summary_magic, 4) != 0) {
        return 0;
    }
    if (prevouts_summary->data[4] != 0) {
        return 0;
    }
    if (!p521_sp_ge_from_bytes_checked(&prevouts_pubkey_sum_ge, &prevouts_summary->data[5])) {
        return 0;
    }
    if (secp256k1_fe_is_zero(&prevouts_pubkey_sum_ge.y) || !secp256k1_ge_is_valid_var(&prevouts_pubkey_sum_ge)) {
        return 0;
    }
    valid_input_hash = secp256k1_scalar_set_b66_seckey(&input_hash_scalar, &prevouts_summary->data[5 + 132]);
    if (!valid_input_hash) {
        return 0;
    }

    valid_scan_key = secp256k1_scalar_set_b66_seckey(&scan_key_scalar, scan_key66);
    secp521r1_declassify(ctx, &valid_scan_key, sizeof(valid_scan_key));
    if (!valid_scan_key) {
        secp256k1_scalar_clear(&scan_key_scalar);
        return 0;
    }

    secp256k1_scalar_mul(&scan_key_scalar, &scan_key_scalar, &input_hash_scalar);

    ret = secp521r1_pubkey_load(ctx, &unlabeled_spend_pubkey_ge, unlabeled_spend_pubkey);
    if (!ret) {
        secp256k1_scalar_clear(&scan_key_scalar);
        return 0;
    }

    p521_sp_create_shared_secret(shared_secret, &prevouts_pubkey_sum_ge, &scan_key_scalar);
    secp256k1_scalar_clear(&scan_key_scalar);

    k_max = (n_tx_outputs < (size_t)SECP521R1_SILENTPAYMENTS_RECIPIENT_GROUP_LIMIT)
        ? (uint32_t)n_tx_outputs : (uint32_t)SECP521R1_SILENTPAYMENTS_RECIPIENT_GROUP_LIMIT;
    for (k = 0; k < k_max; k++) {
        secp256k1_scalar t_k_scalar;
        secp521r1_pubkey unlabeled_output_pk;
        secp256k1_ge unlabeled_output_ge = unlabeled_spend_pubkey_ge;
        secp256k1_ge unlabeled_output_negated_ge;
        secp256k1_gej label_candidates_gej[P521_SP_LABEL_BATCH_SIZE];
        size_t label_batch_idx = 0;
        const unsigned char *label_tweak = NULL;
        secp256k1_ge label_ge;
        size_t j;

        if (!p521_sp_create_output_tweak(ctx, &t_k_scalar, shared_secret, k)) {
            p521_sp_scan_iter_clear(&t_k_scalar, &unlabeled_output_pk, &unlabeled_output_ge,
                                    &unlabeled_output_negated_ge, &label_ge, label_candidates_gej);
            secp256k1_memclear_explicit(shared_secret, sizeof(shared_secret));
            p521_sp_clear_found_outputs(found_outputs, k);
            return 0;
        }
        if (!secp256k1_eckey_pubkey_tweak_add(&unlabeled_output_ge, &t_k_scalar)) {
            p521_sp_scan_iter_clear(&t_k_scalar, &unlabeled_output_pk, &unlabeled_output_ge,
                                    &unlabeled_output_negated_ge, &label_ge, label_candidates_gej);
            secp256k1_memclear_explicit(shared_secret, sizeof(shared_secret));
            p521_sp_clear_found_outputs(found_outputs, k);
            return 0;
        }
        secp256k1_ge_neg(&unlabeled_output_negated_ge, &unlabeled_output_ge);
        secp521r1_pubkey_save(&unlabeled_output_pk, &unlabeled_output_ge);

        found_idx = SIZE_MAX;
        for (j = 0; j < n_tx_outputs; j++) {
            if (secp521r1_ec_pubkey_cmp(ctx, &unlabeled_output_pk, tx_outputs[j]) == 0) {
                label_tweak = NULL;
                found_idx = j;
                if (label_batch_idx > 0) {
                    size_t label_found_idx = p521_sp_check_label_batch(
                        &label_ge, &label_tweak, label_candidates_gej, label_batch_idx,
                        j - label_batch_idx, label_lookup, label_context);
                    if (label_found_idx != SIZE_MAX) {
                        found_idx = label_found_idx;
                    }
                }
                break;
            }

            if (label_lookup != NULL) {
                secp256k1_gej tx_output_gej;
                int loaded;
                loaded = secp521r1_pubkey_load(ctx, &tx_output_ge, tx_outputs[j]);
#ifdef VERIFY
                VERIFY_CHECK(loaded);
#else
                (void)loaded;
#endif
                secp256k1_gej_set_ge(&tx_output_gej, &tx_output_ge);
                secp256k1_gej_add_ge_var(&label_candidates_gej[label_batch_idx],
                                         &tx_output_gej, &unlabeled_output_negated_ge, NULL);
                label_batch_idx++;
                if (label_batch_idx == P521_SP_LABEL_BATCH_SIZE || j == (n_tx_outputs - 1)) {
                    found_idx = p521_sp_check_label_batch(
                        &label_ge, &label_tweak, label_candidates_gej, label_batch_idx,
                        j + 1 - label_batch_idx, label_lookup, label_context);
                    label_batch_idx = 0;
                }
                if (found_idx != SIZE_MAX) {
                    break;
                }
            }
        }

        if (found_idx != SIZE_MAX) {
            found_outputs[k]->output = *tx_outputs[found_idx];
            if (label_tweak != NULL) {
                secp256k1_scalar label_tweak_scalar;
                int overflow = 0;
                secp256k1_scalar_set_b66(&label_tweak_scalar, label_tweak, &overflow);
                if (overflow || secp256k1_scalar_is_zero(&label_tweak_scalar)) {
                    secp256k1_scalar_clear(&label_tweak_scalar);
                    p521_sp_scan_iter_clear(&t_k_scalar, &unlabeled_output_pk, &unlabeled_output_ge,
                                            &unlabeled_output_negated_ge, &label_ge, label_candidates_gej);
                    secp256k1_memclear_explicit(shared_secret, sizeof(shared_secret));
                    p521_sp_clear_found_outputs(found_outputs, (size_t)k + 1);
                    return 0;
                }
                secp256k1_scalar_add(&t_k_scalar, &t_k_scalar, &label_tweak_scalar);
                secp256k1_scalar_clear(&label_tweak_scalar);
                secp256k1_scalar_get_b66(found_outputs[k]->tweak, &t_k_scalar);
                found_outputs[k]->found_with_label = 1;
                p521_sp_label_save(&found_outputs[k]->label, &label_ge);
            } else {
                secp256k1_scalar_get_b66(found_outputs[k]->tweak, &t_k_scalar);
                found_outputs[k]->found_with_label = 0;
                memset(&found_outputs[k]->label, 0, sizeof(found_outputs[k]->label));
            }
            p521_sp_scan_iter_clear(&t_k_scalar, &unlabeled_output_pk, &unlabeled_output_ge,
                                    &unlabeled_output_negated_ge, &label_ge, label_candidates_gej);
            label_tweak = NULL;
        } else {
            p521_sp_scan_iter_clear(&t_k_scalar, &unlabeled_output_pk, &unlabeled_output_ge,
                                    &unlabeled_output_negated_ge, &label_ge, label_candidates_gej);
            break;
        }
    }
    *n_found_outputs = k;

    secp256k1_memclear_explicit(shared_secret, sizeof(shared_secret));
    return 1;
}

#endif /* P521_MODULE_SILENTPAYMENTS_MAIN_H */
