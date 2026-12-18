#ifndef SECP521R1_H
#define SECP521R1_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stddef.h>

/* Visibility and compiler attribute macros (co-includable with secp256k1.h). */
#if !defined(SECP521R1_GNUC_PREREQ)
# if defined(__GNUC__)&&defined(__GNUC_MINOR__)
#  define SECP521R1_GNUC_PREREQ(_maj,_min) \
 ((__GNUC__<<16)+__GNUC_MINOR__>=((_maj)<<16)+(_min))
# else
#  define SECP521R1_GNUC_PREREQ(_maj,_min) 0
# endif
#endif

#if !defined(SECP521R1_API) && defined(SECP521R1_NO_API_VISIBILITY_ATTRIBUTES)
# define SECP521R1_API
#endif
#if !defined(SECP521R1_API)
# if defined(SECP521R1_BUILD)
#  if defined(_WIN32) && (defined(SECP521R1_DLL_EXPORT) || defined(DLL_EXPORT))
#   define SECP521R1_API __declspec(dllexport)
#  elif !defined(_WIN32) && defined(__GNUC__) && (__GNUC__ >= 4)
#   define SECP521R1_API __attribute__ ((visibility ("default")))
#  else
#   define SECP521R1_API
#  endif
# else
#  if defined(_WIN32) && !defined(SECP521R1_STATIC)
#   define SECP521R1_API __declspec(dllimport)
#  else
#   define SECP521R1_API
#  endif
# endif
#endif

#if (!defined(__STDC_VERSION__) || (__STDC_VERSION__ < 199901L))
# if SECP521R1_GNUC_PREREQ(2,7)
#  define SECP521R1_INLINE __inline__
# elif (defined(_MSC_VER))
#  define SECP521R1_INLINE __inline
# else
#  define SECP521R1_INLINE
# endif
#else
# define SECP521R1_INLINE inline
#endif

#if defined(__GNUC__) && SECP521R1_GNUC_PREREQ(3, 4)
# define SECP521R1_WARN_UNUSED_RESULT __attribute__ ((__warn_unused_result__))
#else
# define SECP521R1_WARN_UNUSED_RESULT
#endif

#if !defined(SECP521R1_BUILD) && defined(__GNUC__) && SECP521R1_GNUC_PREREQ(3, 4)
# define SECP521R1_ARG_NONNULL(_x)  __attribute__ ((__nonnull__(_x)))
#else
# define SECP521R1_ARG_NONNULL(_x)
#endif

/* Canonical P-521 byte sizes. */
#define SECP521R1_FIELD_BYTES                66
#define SECP521R1_SCALAR_BYTES               66
#define SECP521R1_PUBKEY_PACKED_BYTES        66
#define SECP521R1_PUBKEY_COMPRESSED_BYTES    67
#define SECP521R1_PUBKEY_UNCOMPRESSED_BYTES 133
#define SECP521R1_ECDSA_COMPACT_BYTES       132
#define SECP521R1_ECDSA_MAX_DER_BYTES       139

/* Opaque context and scratch space types. */
typedef struct secp521r1_context_struct secp521r1_context;
typedef struct secp521r1_scratch_space_struct secp521r1_scratch_space;

/* Opaque parsed NIST P-521 public key (132 bytes: normalized x || y). */
typedef struct {
    unsigned char data[132];
} secp521r1_pubkey;

/* Opaque parsed P-521 ECDSA signature (132 bytes: r || s). */
typedef struct {
    unsigned char data[132];
} secp521r1_ecdsa_signature;

/* Deterministic ECDSA nonce callback (RFC 6979 HMAC-SHA-512 by default). */
typedef int (*secp521r1_nonce_function)(
    unsigned char *nonce66,
    const unsigned char *msg64,
    const unsigned char *key66,
    const unsigned char *algo16,
    void *data,
    unsigned int attempt
);

/* Flags */
#define SECP521R1_FLAGS_TYPE_MASK ((1 << 8) - 1)
#define SECP521R1_FLAGS_TYPE_CONTEXT (1 << 0)
#define SECP521R1_FLAGS_TYPE_COMPRESSION (1 << 1)
#define SECP521R1_FLAGS_BIT_COMPRESSION (1 << 8)
#define SECP521R1_FLAGS_BIT_PACKED (1 << 9)
#define SECP521R1_FLAGS_BIT_CONTEXT_VERIFY (1 << 8)
#define SECP521R1_FLAGS_BIT_CONTEXT_SIGN (1 << 9)
#define SECP521R1_FLAGS_BIT_CONTEXT_DECLASSIFY (1 << 10)

#define SECP521R1_CONTEXT_NONE (SECP521R1_FLAGS_TYPE_CONTEXT)
#define SECP521R1_CONTEXT_VERIFY (SECP521R1_FLAGS_TYPE_CONTEXT | SECP521R1_FLAGS_BIT_CONTEXT_VERIFY)
#define SECP521R1_CONTEXT_SIGN (SECP521R1_FLAGS_TYPE_CONTEXT | SECP521R1_FLAGS_BIT_CONTEXT_SIGN)
#define SECP521R1_CONTEXT_DECLASSIFY (SECP521R1_FLAGS_TYPE_CONTEXT | SECP521R1_FLAGS_BIT_CONTEXT_DECLASSIFY)

/* Public key serialization flags:
 * - SECP521R1_EC_PACKED:       66-byte Roasbeef libp521/v4 (bit 7 = y parity, bits 6..1 = 0, 521-bit x).
 * - SECP521R1_EC_COMPRESSED:   67-byte SEC1 (0x02/0x03 || 66-byte x).
 * - SECP521R1_EC_UNCOMPRESSED: 133-byte SEC1 (0x04 || 66-byte x || 66-byte y). */
#define SECP521R1_EC_PACKED       (SECP521R1_FLAGS_TYPE_COMPRESSION | SECP521R1_FLAGS_BIT_PACKED)
#define SECP521R1_EC_COMPRESSED   (SECP521R1_FLAGS_TYPE_COMPRESSION | SECP521R1_FLAGS_BIT_COMPRESSION)
#define SECP521R1_EC_UNCOMPRESSED (SECP521R1_FLAGS_TYPE_COMPRESSION)

SECP521R1_API void secp521r1_selftest(void);

SECP521R1_API extern const secp521r1_context *const secp521r1_context_static;

SECP521R1_API secp521r1_context *secp521r1_context_create(
    unsigned int flags
) SECP521R1_WARN_UNUSED_RESULT;

SECP521R1_API secp521r1_context *secp521r1_context_clone(
    const secp521r1_context *ctx
) SECP521R1_ARG_NONNULL(1) SECP521R1_WARN_UNUSED_RESULT;

SECP521R1_API void secp521r1_context_destroy(
    secp521r1_context *ctx
);

SECP521R1_API void secp521r1_context_set_illegal_callback(
    secp521r1_context *ctx,
    void (*fun)(const char *message, void *data),
    const void *data
) SECP521R1_ARG_NONNULL(1);

SECP521R1_API void secp521r1_context_set_error_callback(
    secp521r1_context *ctx,
    void (*fun)(const char *message, void *data),
    const void *data
) SECP521R1_ARG_NONNULL(1);

SECP521R1_API secp521r1_scratch_space *secp521r1_scratch_space_create(
    const secp521r1_context *ctx,
    size_t size
) SECP521R1_ARG_NONNULL(1) SECP521R1_WARN_UNUSED_RESULT;

SECP521R1_API void secp521r1_scratch_space_destroy(
    const secp521r1_context *ctx,
    secp521r1_scratch_space *scratch
) SECP521R1_ARG_NONNULL(1);

SECP521R1_API SECP521R1_WARN_UNUSED_RESULT int secp521r1_ec_pubkey_parse(
    const secp521r1_context *ctx,
    secp521r1_pubkey *pubkey,
    const unsigned char *input,
    size_t inputlen
) SECP521R1_ARG_NONNULL(1) SECP521R1_ARG_NONNULL(2) SECP521R1_ARG_NONNULL(3);

SECP521R1_API int secp521r1_ec_pubkey_serialize(
    const secp521r1_context *ctx,
    unsigned char *output,
    size_t *outputlen,
    const secp521r1_pubkey *pubkey,
    unsigned int flags
) SECP521R1_ARG_NONNULL(1) SECP521R1_ARG_NONNULL(2) SECP521R1_ARG_NONNULL(3) SECP521R1_ARG_NONNULL(4);

SECP521R1_API SECP521R1_WARN_UNUSED_RESULT int secp521r1_ec_pubkey_cmp(
    const secp521r1_context *ctx,
    const secp521r1_pubkey *pubkey1,
    const secp521r1_pubkey *pubkey2
) SECP521R1_ARG_NONNULL(1) SECP521R1_ARG_NONNULL(2) SECP521R1_ARG_NONNULL(3);

SECP521R1_API SECP521R1_WARN_UNUSED_RESULT int secp521r1_ec_pubkey_sort(
    const secp521r1_context *ctx,
    const secp521r1_pubkey **pubkeys,
    size_t n_pubkeys
) SECP521R1_ARG_NONNULL(1) SECP521R1_ARG_NONNULL(2);

SECP521R1_API SECP521R1_WARN_UNUSED_RESULT int secp521r1_ecdsa_signature_parse_compact(
    const secp521r1_context *ctx,
    secp521r1_ecdsa_signature *sig,
    const unsigned char *input132
) SECP521R1_ARG_NONNULL(1) SECP521R1_ARG_NONNULL(2) SECP521R1_ARG_NONNULL(3);

SECP521R1_API SECP521R1_WARN_UNUSED_RESULT int secp521r1_ecdsa_signature_parse_der(
    const secp521r1_context *ctx,
    secp521r1_ecdsa_signature *sig,
    const unsigned char *input,
    size_t inputlen
) SECP521R1_ARG_NONNULL(1) SECP521R1_ARG_NONNULL(2) SECP521R1_ARG_NONNULL(3);

SECP521R1_API int secp521r1_ecdsa_signature_serialize_der(
    const secp521r1_context *ctx,
    unsigned char *output,
    size_t *outputlen,
    const secp521r1_ecdsa_signature *sig
) SECP521R1_ARG_NONNULL(1) SECP521R1_ARG_NONNULL(2) SECP521R1_ARG_NONNULL(3) SECP521R1_ARG_NONNULL(4);

SECP521R1_API int secp521r1_ecdsa_signature_serialize_compact(
    const secp521r1_context *ctx,
    unsigned char *output132,
    const secp521r1_ecdsa_signature *sig
) SECP521R1_ARG_NONNULL(1) SECP521R1_ARG_NONNULL(2) SECP521R1_ARG_NONNULL(3);

SECP521R1_API SECP521R1_WARN_UNUSED_RESULT int secp521r1_ecdsa_verify(
    const secp521r1_context *ctx,
    const secp521r1_ecdsa_signature *sig,
    const unsigned char *msghash64,
    const secp521r1_pubkey *pubkey
) SECP521R1_ARG_NONNULL(1) SECP521R1_ARG_NONNULL(2) SECP521R1_ARG_NONNULL(3) SECP521R1_ARG_NONNULL(4);

SECP521R1_API int secp521r1_ecdsa_signature_normalize(
    const secp521r1_context *ctx,
    secp521r1_ecdsa_signature *sigout,
    const secp521r1_ecdsa_signature *sigin
) SECP521R1_ARG_NONNULL(1) SECP521R1_ARG_NONNULL(3);

SECP521R1_API extern const secp521r1_nonce_function secp521r1_nonce_function_rfc6979;
SECP521R1_API extern const secp521r1_nonce_function secp521r1_nonce_function_default;

SECP521R1_API SECP521R1_WARN_UNUSED_RESULT int secp521r1_ecdsa_sign(
    const secp521r1_context *ctx,
    secp521r1_ecdsa_signature *sig,
    const unsigned char *msghash64,
    const unsigned char *seckey66,
    secp521r1_nonce_function noncefp,
    const void *ndata
) SECP521R1_ARG_NONNULL(1) SECP521R1_ARG_NONNULL(2) SECP521R1_ARG_NONNULL(3) SECP521R1_ARG_NONNULL(4);

SECP521R1_API SECP521R1_WARN_UNUSED_RESULT int secp521r1_ec_seckey_verify(
    const secp521r1_context *ctx,
    const unsigned char *seckey66
) SECP521R1_ARG_NONNULL(1) SECP521R1_ARG_NONNULL(2);

SECP521R1_API SECP521R1_WARN_UNUSED_RESULT int secp521r1_ec_pubkey_create(
    const secp521r1_context *ctx,
    secp521r1_pubkey *pubkey,
    const unsigned char *seckey66
) SECP521R1_ARG_NONNULL(1) SECP521R1_ARG_NONNULL(2) SECP521R1_ARG_NONNULL(3);

SECP521R1_API SECP521R1_WARN_UNUSED_RESULT int secp521r1_ec_seckey_negate(
    const secp521r1_context *ctx,
    unsigned char *seckey66
) SECP521R1_ARG_NONNULL(1) SECP521R1_ARG_NONNULL(2);

SECP521R1_API SECP521R1_WARN_UNUSED_RESULT int secp521r1_ec_pubkey_negate(
    const secp521r1_context *ctx,
    secp521r1_pubkey *pubkey
) SECP521R1_ARG_NONNULL(1) SECP521R1_ARG_NONNULL(2);

SECP521R1_API SECP521R1_WARN_UNUSED_RESULT int secp521r1_ec_seckey_tweak_add(
    const secp521r1_context *ctx,
    unsigned char *seckey66,
    const unsigned char *tweak66
) SECP521R1_ARG_NONNULL(1) SECP521R1_ARG_NONNULL(2) SECP521R1_ARG_NONNULL(3);

SECP521R1_API SECP521R1_WARN_UNUSED_RESULT int secp521r1_ec_pubkey_tweak_add(
    const secp521r1_context *ctx,
    secp521r1_pubkey *pubkey,
    const unsigned char *tweak66
) SECP521R1_ARG_NONNULL(1) SECP521R1_ARG_NONNULL(2) SECP521R1_ARG_NONNULL(3);

SECP521R1_API SECP521R1_WARN_UNUSED_RESULT int secp521r1_ec_seckey_tweak_mul(
    const secp521r1_context *ctx,
    unsigned char *seckey66,
    const unsigned char *tweak66
) SECP521R1_ARG_NONNULL(1) SECP521R1_ARG_NONNULL(2) SECP521R1_ARG_NONNULL(3);

SECP521R1_API SECP521R1_WARN_UNUSED_RESULT int secp521r1_ec_pubkey_tweak_mul(
    const secp521r1_context *ctx,
    secp521r1_pubkey *pubkey,
    const unsigned char *tweak66
) SECP521R1_ARG_NONNULL(1) SECP521R1_ARG_NONNULL(2) SECP521R1_ARG_NONNULL(3);

SECP521R1_API SECP521R1_WARN_UNUSED_RESULT int secp521r1_context_randomize(
    secp521r1_context *ctx,
    const unsigned char *seed32
) SECP521R1_ARG_NONNULL(1);

SECP521R1_API SECP521R1_WARN_UNUSED_RESULT int secp521r1_ec_pubkey_combine(
    const secp521r1_context *ctx,
    secp521r1_pubkey *out,
    const secp521r1_pubkey *const *ins,
    size_t n
) SECP521R1_ARG_NONNULL(1) SECP521R1_ARG_NONNULL(2) SECP521R1_ARG_NONNULL(3);

/* Compute Roasbeef libp521/v4 length-framed SHAKE256:
 *   D(outlen, tag, msg) = SHAKE256(F("libp521/v4") || F("SHAKE256") || F(tag) || U64_BE(outlen) || F(msg)).
 * out may be NULL when outlen == 0; tag may be NULL when taglen == 0; msg may be NULL when msglen == 0. */
SECP521R1_API SECP521R1_WARN_UNUSED_RESULT int secp521r1_tagged_shake256(
    const secp521r1_context *ctx,
    unsigned char *out,
    size_t outlen,
    const unsigned char *tag,
    size_t taglen,
    const unsigned char *msg,
    size_t msglen
) SECP521R1_ARG_NONNULL(1);

/* Compute FIPS 180-4 SHA-512 digest (64 bytes). */
SECP521R1_API SECP521R1_WARN_UNUSED_RESULT int secp521r1_sha512(
    const secp521r1_context *ctx,
    unsigned char *out64,
    const unsigned char *msg,
    size_t msglen
) SECP521R1_ARG_NONNULL(1) SECP521R1_ARG_NONNULL(2);

#ifdef __cplusplus
}
#endif

#endif /* SECP521R1_H */
