/***********************************************************************
 * Copyright (c) Pieter Wuille, Gregory Maxwell, Peter Dettman         *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP256K1_PRECOMPUTED_ECMULT_H
#define SECP256K1_PRECOMPUTED_ECMULT_H

#include "group.h"
#include "util_local_visibility.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifndef ECMULT_WINDOW_SIZE
#define ECMULT_WINDOW_SIZE 13
#endif

#define ECMULT_TABLE_SIZE(w) (1L << ((w) - 2))

#ifdef EXHAUSTIVE_TEST_ORDER
#  if EXHAUSTIVE_TEST_ORDER == 61
#    define WINDOW_G 5
#  elif EXHAUSTIVE_TEST_ORDER == 17
#    define WINDOW_G 4
#  elif EXHAUSTIVE_TEST_ORDER == 7
#    define WINDOW_G 3
#  else
#    error "Unknown EXHAUSTIVE_TEST_ORDER"
#  endif
#  define ECMULT_TABLE_SIZE_G ECMULT_TABLE_SIZE(WINDOW_G)
SECP256K1_LOCAL_VAR secp256k1_ge_storage p521_pre_g[ECMULT_TABLE_SIZE_G];
SECP256K1_LOCAL_VAR secp256k1_ge_storage p521_pre_g_261[ECMULT_TABLE_SIZE_G];
#else
#  define WINDOW_G ECMULT_WINDOW_SIZE
#  define ECMULT_TABLE_SIZE_G ECMULT_TABLE_SIZE(WINDOW_G)
SECP256K1_LOCAL_VAR const secp256k1_ge_storage p521_pre_g[ECMULT_TABLE_SIZE_G];
SECP256K1_LOCAL_VAR const secp256k1_ge_storage p521_pre_g_261[ECMULT_TABLE_SIZE_G];
#endif

#ifdef __cplusplus
}
#endif

#endif /* SECP256K1_PRECOMPUTED_ECMULT_H */
