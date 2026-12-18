/***********************************************************************
 * Copyright (c) 2021 Jonas Nick                                       *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP521R1_MODULE_MUSIG_SESSION_H
#define SECP521R1_MODULE_MUSIG_SESSION_H

#include "../../group.h"
#include "../../scalar.h"

typedef struct {
    secp256k1_ge fin_nonce;
    secp256k1_scalar noncecoef; /* b */
    secp256k1_scalar challenge; /* e */
    secp256k1_scalar tweak_term; /* e * tweak_acc (mod n) */
} p521_musig_session_internal;

#endif /* SECP521R1_MODULE_MUSIG_SESSION_H */
