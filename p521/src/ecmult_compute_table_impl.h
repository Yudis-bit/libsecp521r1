/***********************************************************************
 * Copyright (c) Pieter Wuille, Gregory Maxwell, Peter Dettman         *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_ECMULT_COMPUTE_TABLE_IMPL_H
#define SECP256K1_ECMULT_COMPUTE_TABLE_IMPL_H

#include "ecmult_compute_table.h"
#include "group_impl.h"
#include "field_impl.h"
#include "util.h"

/* Compute odd multiples table [1*gen, 3*gen, ..., (2*n - 1)*gen] in affine storage. */
static void secp256k1_ecmult_compute_table(secp256k1_ge_storage *table, int window_g, const secp256k1_gej *gen) {
    secp256k1_gej gj;
    secp256k1_ge ge, dgen;
    secp256k1_gej dgenj;
    int j;
    int table_size = 1 << (window_g - 2);

    gj = *gen;
    secp256k1_ge_set_gej_var(&ge, &gj);
    secp256k1_ge_to_storage(&table[0], &ge);

    secp256k1_gej_double_var(&dgenj, gen, NULL);
    secp256k1_ge_set_gej_var(&dgen, &dgenj);

    for (j = 1; j < table_size; j++) {
        secp256k1_gej_add_ge_var(&gj, &gj, &dgen, NULL);
        secp256k1_ge_set_gej_var(&ge, &gj);
        secp256k1_ge_to_storage(&table[j], &ge);
    }
}

static void secp256k1_ecmult_compute_two_tables(secp256k1_ge_storage *table, secp256k1_ge_storage *table_261, int window_g, const secp256k1_ge *gen) {
    secp256k1_gej gj, g261;
    int i;

    secp256k1_gej_set_ge(&gj, gen);
    secp256k1_ecmult_compute_table(table, window_g, &gj);

    g261 = gj;
    for (i = 0; i < P521_SC_SPLIT_G; i++) {
        secp256k1_gej_double_var(&g261, &g261, NULL);
    }
    secp256k1_ecmult_compute_table(table_261, window_g, &g261);
}

#endif /* SECP256K1_ECMULT_COMPUTE_TABLE_IMPL_H */
