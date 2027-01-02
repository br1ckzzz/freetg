/* FreeTG C11 AWS-LC FFI shim:
 * - Part A: Sans-I/O memory-BIO TLS 1.2 + TLS 1.3 client (`freetg_tls_*`) with strict X.509
 *   certificate, explicit trust-anchor, and SAN hostname/IP verification.
 * - Part B: Hardware-accelerated AES-256-CTR (`freetg_aes256_ctr_xor_blocks`) via stack-allocated
 *   `EVP_CIPHER_CTX` + `EVP_aes_256_ctr()` with exact 128-bit big-endian counter carry arithmetic.
 *
 * Isolation & safety invariants:
 * - Never loads default system CA paths or config files; trust anchors are added exclusively via
 *   `freetg_tls_conn_add_anchor`.
 * - Never retains caller pointers past return, never prints, and never aborts/exits.
 * - Clears AWS-LC's thread-local error queue (`ERR_clear_error`) on every entry and exit path.
 * - Cleanses sensitive stack/heap state with `OPENSSL_cleanse` on cleanup.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/asn1.h>
#include <openssl/base.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/mem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>

#ifndef OPENSSL_IS_AWSLC
#error "freetg_awslc requires AWS-LC headers"
#endif
#ifdef OPENSSL_NO_THREADS
#error "freetg_awslc requires AWS-LC built with thread support"
#endif

enum {
    STATUS_OK = 0,
    STATUS_NEED_MORE = 1,
    STATUS_ESTABLISHED = 2,
    STATUS_DATA = 3,
    STATUS_HANDLED = 4,
    STATUS_PEER_CLOSED = 5,
    STATUS_SHUTDOWN_SENT = 6,

    STATUS_ERR_INVALID_ARG = -1,
    STATUS_ERR_NOMEM = -2,
    STATUS_ERR_STATE = -5,
    STATUS_ERR_BUF_TOO_SMALL = -6,
    STATUS_ERR_TLS = -7
};

enum {
    NAME_KIND_DNS = 0,
    NAME_KIND_IP4 = 1,
    NAME_KIND_IP6 = 2
};

enum {
    ERR_KIND_NONE = 0,
    ERR_KIND_CERT = 1,
    ERR_KIND_ALERT = 2,
    ERR_KIND_PROTOCOL = 3,
    ERR_KIND_TRUNCATED = 4
};

enum {
    PHASE_CLIENT_HELLO = 0,
    PHASE_SERVER_HELLO = 1,
    PHASE_ENCRYPTED_EXTENSIONS = 2,
    PHASE_CERTIFICATE = 3,
    PHASE_CERTIFICATE_VERIFY = 4,
    PHASE_FINISHED = 5,
    PHASE_CONNECTED = 6
};

enum {
    CERT_BAD_ENCODING = 0,
    CERT_NOT_VERSION3 = 1,
    CERT_UNSUPPORTED_KEY = 2,
    CERT_UNSUPPORTED_SIGNATURE = 3,
    CERT_BAD_SIGNATURE = 4,
    CERT_NOT_YET_VALID = 5,
    CERT_EXPIRED = 6,
    CERT_UNKNOWN_ISSUER = 7,
    CERT_NOT_CA = 8,
    CERT_CA_AS_LEAF = 9,
    CERT_PATH_LEN_EXCEEDED = 10,
    CERT_CHAIN_TOO_DEEP = 11,
    CERT_KEY_USAGE = 12,
    CERT_EXTENDED_KEY_USAGE = 13,
    CERT_UNKNOWN_CRITICAL_EXT = 14,
    CERT_NAME_MISMATCH = 15,
    CERT_NAME_CONSTRAINTS = 16
};

enum {
    RULE_BAD_RECORD = 0,
    RULE_RECORD_OVERFLOW = 1,
    RULE_BAD_RECORD_MAC = 2,
    RULE_SEQ_OVERFLOW = 3,
    RULE_UNEXPECTED_MESSAGE = 4,
    RULE_DECODE = 5,
    RULE_ILLEGAL_PARAMETER = 6,
    RULE_VERSION_DOWNGRADE = 7,
    RULE_UNSUPPORTED_EXTENSION = 8,
    RULE_MISSING_EXTENSION = 9,
    RULE_NO_APPLICATION_PROTOCOL = 10,
    RULE_NO_COMMON_SUITE = 11,
    RULE_NO_COMMON_SIGNATURE = 12,
    RULE_NO_COMMON_GROUP = 13,
    RULE_BAD_KEY_SHARE = 14,
    RULE_BAD_SIGNATURE_SCHEME = 15,
    RULE_BAD_CERTIFICATE_VERIFY = 16,
    RULE_BAD_FINISHED = 17,
    RULE_CHAIN_TOO_LARGE = 18,
    RULE_RENEGOTIATION = 19,
    RULE_BAD_CHANGE_CIPHER_SPEC = 20,
    RULE_INTERNAL_ERROR = 21,
    RULE_UNRECOGNIZED_NAME = 22
};

enum {
    STATE_INIT = 0,
    STATE_HANDSHAKING = 1,
    STATE_ESTABLISHED = 2,
    STATE_CLOSED = 3,
    STATE_FAILED = 4
};

#define MAX_PLAIN_RECORD 16384u
#define MAX_WRITE_CHUNK (MAX_PLAIN_RECORD * 64u)
#define MAX_DNS_LEN 253u
#define MAX_ALPN_PROTO_LEN 255u
#define MAX_CERT_LIST_BYTES 65536L
#define MAX_VERIFY_DEPTH 7
#define MAX_SIG_SCHEMES 6u
#define MAX_GROUPS 3u
#define MAX_IDLE_RECORDS 32u

static const char TLS13_CIPHERSUITES[] =
    "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256";

static const char TLS12_CIPHER_LIST[] =
    "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
    "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:"
    "ECDHE-ECDSA-AES128-SHA:ECDHE-RSA-AES128-SHA:"
    "ECDHE-ECDSA-AES256-SHA:ECDHE-RSA-AES256-SHA:"
    "AES128-GCM-SHA256:AES256-GCM-SHA384";

static const uint16_t CERT_AND_TLS12_RSA_SIGALGS[3] = {
    SSL_SIGN_RSA_PKCS1_SHA256,
    SSL_SIGN_RSA_PKCS1_SHA384,
    SSL_SIGN_RSA_PKCS1_SHA512,
};

typedef struct {
    uint32_t kind;
    uint32_t code;
    uint32_t phase;
    uint32_t depth;
} freetg_raw_error;

typedef struct {
    uint64_t consumed;
    uint64_t tx_pending;
    int64_t not_after;
    uint32_t verified_count;
    uint32_t chain_len;
    uint16_t suite_code;
    uint16_t group_code;
    uint16_t scheme_code;
    uint16_t alpn_len;
} freetg_raw_step_out;

typedef struct {
    uint64_t consumed;
    uint64_t plain_len;
    uint64_t tx_pending;
    uint32_t has_pending;
    uint32_t peer_closed;
} freetg_raw_open_out;

_Static_assert(sizeof(void *) <= sizeof(uint64_t), "opaque handle fits in u64");
_Static_assert(sizeof(freetg_raw_error) == 16u, "freetg_raw_error ABI size");
_Static_assert(sizeof(freetg_raw_step_out) == 40u, "freetg_raw_step_out ABI size");
_Static_assert(offsetof(freetg_raw_step_out, suite_code) == 32u, "suite_code offset");
_Static_assert(sizeof(freetg_raw_open_out) == 32u, "freetg_raw_open_out ABI size");

typedef struct freetg_tls_ctx {
    uint8_t alive;
} freetg_tls_ctx;

typedef struct freetg_tls_conn {
    SSL_CTX *ssl_ctx;
    SSL *ssl;
    BIO *rbio; /* owned by ssl after SSL_set_bio */
    BIO *wbio; /* owned by ssl after SSL_set_bio */
    uint8_t *alpn_wire;
    size_t alpn_len;
    int verify_err;
    uint8_t verify_depth;
    uint8_t rx_alert_seen;
    uint8_t rx_alert_code;
    uint8_t saw_app_header;
    uint8_t saw_non_app;
    uint8_t saw_rx_record;
    uint8_t hs_phase;
    uint8_t rx_hs_msgs;
    uint8_t idle;
    uint8_t peer_closed;
    uint8_t state;
} freetg_tls_conn;

static void leave_ssl(void) {
    ERR_clear_error();
}

static void clear_err(freetg_raw_error *err) {
    if (err != NULL) {
        memset(err, 0, sizeof(*err));
    }
}

static void set_proto_err(freetg_raw_error *err, uint32_t rule, uint32_t phase) {
    if (err == NULL) {
        return;
    }
    err->kind = ERR_KIND_PROTOCOL;
    err->code = rule;
    err->phase = phase;
    err->depth = 0u;
}

static void set_cert_err(freetg_raw_error *err, uint32_t fault, uint32_t depth) {
    if (err == NULL) {
        return;
    }
    err->kind = ERR_KIND_CERT;
    err->code = fault;
    err->phase = PHASE_CERTIFICATE;
    err->depth = depth > 255u ? 255u : depth;
}

static void set_alert_err(freetg_raw_error *err, uint8_t code, uint32_t phase) {
    if (err == NULL) {
        return;
    }
    err->kind = ERR_KIND_ALERT;
    err->code = (uint32_t)code;
    err->phase = phase;
    err->depth = 0u;
}

static void conn_destroy(freetg_tls_conn *c) {
    if (c == NULL) {
        return;
    }
    if (c->wbio != NULL) {
        (void)BIO_reset(c->wbio);
    }
    if (c->ssl != NULL) {
        SSL_free(c->ssl);
    }
    if (c->ssl_ctx != NULL) {
        SSL_CTX_free(c->ssl_ctx);
    }
    if (c->alpn_wire != NULL) {
        OPENSSL_cleanse(c->alpn_wire, c->alpn_len);
        free(c->alpn_wire);
    }
    OPENSSL_cleanse(c, sizeof(*c));
    free(c);
}

static int fits_time_t(int64_t secs, time_t *out) {
    const int is_unsigned = ((time_t)-1 > (time_t)0);
    if (is_unsigned && secs < 0) {
        return 0;
    }
    if (sizeof(time_t) < sizeof(int64_t)) {
        if (sizeof(time_t) != 4u) {
            return 0;
        }
        if (is_unsigned) {
            if (secs > (int64_t)UINT32_MAX) {
                return 0;
            }
        } else if (secs < (int64_t)INT32_MIN || secs > (int64_t)INT32_MAX) {
            return 0;
        }
    }
    *out = (time_t)secs;
    return 1;
}

static int alpn_wire_contains(const uint8_t *wire, size_t wire_len,
                              const uint8_t *proto, size_t proto_len) {
    size_t off = 0u;
    while (off < wire_len) {
        size_t plen = (size_t)wire[off];
        if (plen > wire_len - off - 1u) {
            return 0;
        }
        if (plen == proto_len && memcmp(wire + off + 1u, proto, plen) == 0) {
            return 1;
        }
        off += 1u + plen;
    }
    return 0;
}

static int sig_code_supported(uint16_t code) {
    switch (code) {
        case SSL_SIGN_ECDSA_SECP256R1_SHA256:
        case SSL_SIGN_ECDSA_SECP384R1_SHA384:
        case SSL_SIGN_ED25519:
        case SSL_SIGN_RSA_PSS_RSAE_SHA256:
        case SSL_SIGN_RSA_PSS_RSAE_SHA384:
        case SSL_SIGN_RSA_PSS_RSAE_SHA512:
            return 1;
        default:
            return 0;
    }
}

static int build_sigalg_prefs(const uint16_t *codes, size_t count,
                              uint16_t *out, size_t cap, size_t *out_len) {
    if (codes == NULL || count == 0u || count > MAX_SIG_SCHEMES || count + 3u > cap) {
        return 0;
    }
    for (size_t i = 0u; i < count; i++) {
        if (!sig_code_supported(codes[i])) {
            return 0;
        }
        for (size_t j = 0u; j < i; j++) {
            if (codes[j] == codes[i]) {
                return 0;
            }
        }
        out[i] = codes[i];
    }
    out[count] = CERT_AND_TLS12_RSA_SIGALGS[0];
    out[count + 1u] = CERT_AND_TLS12_RSA_SIGALGS[1];
    out[count + 2u] = CERT_AND_TLS12_RSA_SIGALGS[2];
    *out_len = count + 3u;
    return 1;
}

static uint16_t map_group_id(uint16_t id) {
    if (id == 0x001du || id == 0x0017u || id == 0x0018u) {
        return id;
    }
    return 0u;
}

static int build_group_prefs(const uint16_t *codes, size_t count,
                             uint16_t out[MAX_GROUPS], size_t *out_len) {
    if (count == 0u) {
        out[0] = 0x001du;
        out[1] = 0x0017u;
        out[2] = 0x0018u;
        *out_len = 3u;
        return 1;
    }
    if (codes == NULL || count > MAX_GROUPS) {
        return 0;
    }
    for (size_t i = 0u; i < count; i++) {
        if (map_group_id(codes[i]) == 0u) {
            return 0;
        }
        for (size_t j = 0u; j < i; j++) {
            if (codes[j] == codes[i]) {
                return 0;
            }
        }
        out[i] = codes[i];
    }
    *out_len = count;
    return 1;
}

static int check_issuer_ca(X509 *cert) {
    if (cert == NULL) {
        return X509_V_ERR_INVALID_CA;
    }
    int is_ca = X509_check_ca(cert);
    uint32_t ex_flags = X509_get_extension_flags(cert);
    if ((ex_flags & EXFLAG_INVALID) != 0u) {
        return X509_V_ERR_INVALID_EXTENSION;
    }
    if (is_ca != 1 || (ex_flags & EXFLAG_CA) == 0u) {
        return X509_V_ERR_INVALID_CA;
    }
    return X509_V_OK;
}

static int verify_record_cb(int preverify_ok, X509_STORE_CTX *xctx) {
    if (xctx == NULL) {
        return 0;
    }
    int idx = SSL_get_ex_data_X509_STORE_CTX_idx();
    SSL *ssl = (idx >= 0) ? (SSL *)X509_STORE_CTX_get_ex_data(xctx, idx) : NULL;
    freetg_tls_conn *c = (ssl != NULL) ? (freetg_tls_conn *)SSL_get_app_data(ssl) : NULL;
    if (c == NULL) {
        return 0;
    }
    int depth = X509_STORE_CTX_get_error_depth(xctx);
    if (preverify_ok && depth >= 1) {
        int verr = check_issuer_ca(X509_STORE_CTX_get_current_cert(xctx));
        if (verr != X509_V_OK) {
            X509_STORE_CTX_set_error(xctx, verr);
            preverify_ok = 0;
        }
    }
    if (!preverify_ok) {
        c->verify_err = X509_STORE_CTX_get_error(xctx);
        c->verify_depth = (depth < 0) ? 0u : (depth > 255 ? 255u : (uint8_t)depth);
    }
    return preverify_ok;
}

static void info_alert_cb(const SSL *ssl, int where, int ret) {
    if ((where & SSL_CB_READ_ALERT) != SSL_CB_READ_ALERT || ssl == NULL) {
        return;
    }
    freetg_tls_conn *c = (freetg_tls_conn *)SSL_get_app_data(ssl);
    if (c == NULL) {
        return;
    }
    int level = (ret >> 8) & 0xff;
    int desc = ret & 0xff;
    if (level == SSL3_AL_FATAL ||
        (desc != SSL_AD_CLOSE_NOTIFY && desc != SSL_AD_USER_CANCELLED)) {
        c->rx_alert_seen = 1u;
        c->rx_alert_code = (uint8_t)desc;
    }
}

static void msg_record_cb(int write_p, int version, int content_type,
                          const void *buf, size_t len, SSL *ssl, void *arg) {
    (void)version;
    (void)arg;
    if (buf == NULL || ssl == NULL || len == 0u) {
        return;
    }
    freetg_tls_conn *c = (freetg_tls_conn *)SSL_get_app_data(ssl);
    if (c == NULL) {
        return;
    }
    const uint8_t *bytes = (const uint8_t *)buf;
    if (write_p != 0) {
        if (c->state == STATE_HANDSHAKING && content_type == SSL3_RT_HANDSHAKE) {
            if (bytes[0] == SSL3_MT_CLIENT_HELLO) {
                c->hs_phase = PHASE_SERVER_HELLO;
            } else if (bytes[0] == SSL3_MT_FINISHED) {
                c->hs_phase = PHASE_FINISHED;
            }
        }
        return;
    }
    if (c->state == STATE_HANDSHAKING) {
        if (content_type == SSL3_RT_HANDSHAKE) {
            switch (bytes[0]) {
                case SSL3_MT_SERVER_HELLO:
                    c->hs_phase = PHASE_SERVER_HELLO;
                    break;
                case SSL3_MT_ENCRYPTED_EXTENSIONS:
                    c->hs_phase = PHASE_ENCRYPTED_EXTENSIONS;
                    break;
                case SSL3_MT_CERTIFICATE_REQUEST:
                case SSL3_MT_CERTIFICATE:
                    c->hs_phase = PHASE_CERTIFICATE;
                    break;
                case SSL3_MT_SERVER_KEY_EXCHANGE:
                case SSL3_MT_CERTIFICATE_VERIFY:
                    c->hs_phase = PHASE_CERTIFICATE_VERIFY;
                    break;
                case SSL3_MT_SERVER_DONE:
                case SSL3_MT_FINISHED:
                    c->hs_phase = PHASE_FINISHED;
                    break;
                default:
                    break;
            }
        }
        return;
    }
    if (c->state != STATE_ESTABLISHED) {
        return;
    }
    if (content_type == SSL3_RT_HEADER && len >= 5u) {
        c->saw_rx_record = 1u;
        uint16_t rlen = (uint16_t)(((uint16_t)bytes[3] << 8) | (uint16_t)bytes[4]);
        if (bytes[0] == SSL3_RT_APPLICATION_DATA &&
            SSL_version(c->ssl) == TLS1_3_VERSION && rlen == 17u) {
            c->saw_app_header = 1u;
        } else {
            c->saw_non_app = 1u;
        }
    } else if (content_type == SSL3_RT_HANDSHAKE) {
        c->saw_non_app = 1u;
        if (c->rx_hs_msgs <= MAX_IDLE_RECORDS) {
            c->rx_hs_msgs++;
        }
    } else if (content_type == SSL3_RT_ALERT || content_type == SSL3_RT_CHANGE_CIPHER_SPEC) {
        c->saw_non_app = 1u;
    }
}

static int charge_idle(freetg_tls_conn *c, uint32_t count, freetg_raw_error *err) {
    if (count > MAX_IDLE_RECORDS || (uint32_t)c->idle > MAX_IDLE_RECORDS - count) {
        (void)BIO_reset(c->wbio);
        c->state = STATE_FAILED;
        set_proto_err(err, RULE_UNEXPECTED_MESSAGE, PHASE_CONNECTED);
        return 0;
    }
    c->idle = (uint8_t)((uint32_t)c->idle + count);
    return 1;
}

static uint32_t current_phase(const freetg_tls_conn *c, uint32_t fallback) {
    if (c->state == STATE_ESTABLISHED) {
        return PHASE_CONNECTED;
    }
    if (c->state == STATE_INIT) {
        return PHASE_CLIENT_HELLO;
    }
    if (c->hs_phase <= PHASE_CONNECTED) {
        return (uint32_t)c->hs_phase;
    }
    return fallback;
}

static void map_verify_error(long vr, uint32_t depth, freetg_raw_error *err) {
    switch (vr) {
        case X509_V_ERR_CERT_NOT_YET_VALID:
            set_cert_err(err, CERT_NOT_YET_VALID, depth);
            return;
        case X509_V_ERR_CERT_HAS_EXPIRED:
            set_cert_err(err, CERT_EXPIRED, depth);
            return;
        case X509_V_ERR_HOSTNAME_MISMATCH:
        case X509_V_ERR_IP_ADDRESS_MISMATCH:
            set_cert_err(err, CERT_NAME_MISMATCH, depth);
            return;
        case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT:
        case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY:
        case X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE:
        case X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT:
        case X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN:
        case X509_V_ERR_CERT_UNTRUSTED:
        case X509_V_ERR_CERT_REJECTED:
        case X509_V_ERR_CERT_REVOKED:
        case X509_V_ERR_SUBJECT_ISSUER_MISMATCH:
        case X509_V_ERR_AKID_SKID_MISMATCH:
        case X509_V_ERR_AKID_ISSUER_SERIAL_MISMATCH:
            set_cert_err(err, CERT_UNKNOWN_ISSUER, depth);
            return;
        case X509_V_ERR_CERT_SIGNATURE_FAILURE:
        case X509_V_ERR_UNABLE_TO_DECRYPT_CERT_SIGNATURE:
            set_cert_err(err, CERT_BAD_SIGNATURE, depth);
            return;
        case X509_V_ERR_CA_MD_TOO_WEAK:
            set_cert_err(err, CERT_UNSUPPORTED_SIGNATURE, depth);
            return;
        case X509_V_ERR_UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY:
        case X509_V_ERR_EE_KEY_TOO_SMALL:
        case X509_V_ERR_CA_KEY_TOO_SMALL:
        case X509_V_ERR_EC_KEY_EXPLICIT_PARAMS:
            set_cert_err(err, CERT_UNSUPPORTED_KEY, depth);
            return;
        case X509_V_ERR_INVALID_CA:
            set_cert_err(err, CERT_NOT_CA, depth);
            return;
        case X509_V_ERR_INVALID_NON_CA:
            set_cert_err(err, CERT_CA_AS_LEAF, depth);
            return;
        case X509_V_ERR_PATH_LENGTH_EXCEEDED:
        case X509_V_ERR_PROXY_PATH_LENGTH_EXCEEDED:
            set_cert_err(err, CERT_PATH_LEN_EXCEEDED, depth);
            return;
        case X509_V_ERR_CERT_CHAIN_TOO_LONG:
            set_cert_err(err, CERT_CHAIN_TOO_DEEP, depth);
            return;
        case X509_V_ERR_KEYUSAGE_NO_CERTSIGN:
        case X509_V_ERR_KEYUSAGE_NO_DIGITAL_SIGNATURE:
            set_cert_err(err, CERT_KEY_USAGE, depth);
            return;
        case X509_V_ERR_INVALID_PURPOSE:
            set_cert_err(err, CERT_EXTENDED_KEY_USAGE, depth);
            return;
        case X509_V_ERR_UNHANDLED_CRITICAL_EXTENSION:
            set_cert_err(err, CERT_UNKNOWN_CRITICAL_EXT, depth);
            return;
        case X509_V_ERR_PERMITTED_VIOLATION:
        case X509_V_ERR_EXCLUDED_VIOLATION:
        case X509_V_ERR_SUBTREE_MINMAX:
        case X509_V_ERR_UNSUPPORTED_CONSTRAINT_TYPE:
        case X509_V_ERR_UNSUPPORTED_CONSTRAINT_SYNTAX:
        case X509_V_ERR_UNSUPPORTED_NAME_SYNTAX:
        case X509_V_ERR_NAME_CONSTRAINTS_WITHOUT_SANS:
            set_cert_err(err, CERT_NAME_CONSTRAINTS, depth);
            return;
        case X509_V_ERR_OUT_OF_MEM:
        case X509_V_ERR_INVALID_CALL:
        case X509_V_ERR_STORE_LOOKUP:
            set_proto_err(err, RULE_INTERNAL_ERROR, PHASE_CERTIFICATE);
            return;
        case X509_V_ERR_INVALID_EXTENSION:
        default:
            set_cert_err(err, CERT_BAD_ENCODING, depth);
            return;
    }
}

static uint32_t map_ssl_reason(int reason, uint32_t phase) {
    switch (reason) {
        case SSL_R_DECRYPTION_FAILED:
        case SSL_R_DECRYPTION_FAILED_OR_BAD_RECORD_MAC:
            return RULE_BAD_RECORD_MAC;
        case SSL_R_RECORD_TOO_LARGE:
        case SSL_R_ENCRYPTED_LENGTH_TOO_LONG:
        case SSL_R_DATA_LENGTH_TOO_LONG:
            return RULE_RECORD_OVERFLOW;
        case SSL_R_RECORD_LENGTH_MISMATCH:
        case SSL_R_UNEXPECTED_RECORD:
            return RULE_BAD_RECORD;
        case SSL_R_BAD_CHANGE_CIPHER_SPEC:
            return RULE_BAD_CHANGE_CIPHER_SPEC;
        case SSL_R_UNEXPECTED_MESSAGE:
        case SSL_R_EXCESS_HANDSHAKE_DATA:
        case SSL_R_TOO_MANY_KEY_UPDATES:
        case SSL_R_TOO_MANY_WARNING_ALERTS:
        case SSL_R_TOO_MANY_EMPTY_FRAGMENTS:
            return RULE_UNEXPECTED_MESSAGE;
        case SSL_R_DECODE_ERROR:
        case SSL_R_BAD_HANDSHAKE_RECORD:
        case SSL_R_BAD_PACKET_LENGTH:
        case SSL_R_BAD_LENGTH:
        case SSL_R_LENGTH_MISMATCH:
        case SSL_R_BAD_DIGEST_LENGTH:
            return RULE_DECODE;
        case SSL_R_UNSUPPORTED_PROTOCOL:
        case SSL_R_VERSION_TOO_LOW:
        case SSL_R_VERSION_TOO_HIGH:
        case SSL_R_WRONG_VERSION_NUMBER:
        case SSL_R_WRONG_SSL_VERSION:
        case SSL_R_NO_PROTOCOLS_AVAILABLE:
        case SSL_R_INAPPROPRIATE_FALLBACK:
            return RULE_VERSION_DOWNGRADE;
        case SSL_R_UNEXPECTED_EXTENSION:
            return RULE_UNSUPPORTED_EXTENSION;
        case SSL_R_MISSING_EXTENSION:
        case SSL_R_MISSING_KEY_SHARE:
            return RULE_MISSING_EXTENSION;
        case SSL_R_NO_APPLICATION_PROTOCOL:
            return RULE_NO_APPLICATION_PROTOCOL;
        case SSL_R_NO_SHARED_CIPHER:
        case SSL_R_NO_CIPHERS_AVAILABLE:
            return RULE_NO_COMMON_SUITE;
        case SSL_R_NO_COMMON_SIGNATURE_ALGORITHMS:
            return RULE_NO_COMMON_SIGNATURE;
        case SSL_R_NO_SHARED_GROUP:
        case SSL_R_WRONG_CURVE:
            return RULE_NO_COMMON_GROUP;
        case SSL_R_BAD_ECPOINT:
            return RULE_BAD_KEY_SHARE;
        case SSL_R_WRONG_SIGNATURE_TYPE:
            return RULE_BAD_SIGNATURE_SCHEME;
        case SSL_R_BAD_SIGNATURE:
            return RULE_BAD_CERTIFICATE_VERIFY;
        case SSL_R_DIGEST_CHECK_FAILED:
            return RULE_BAD_FINISHED;
        case SSL_R_EXCESSIVE_MESSAGE_SIZE:
            return (phase == PHASE_CERTIFICATE) ? RULE_CHAIN_TOO_LARGE : RULE_DECODE;
        case SSL_R_ERROR_PARSING_EXTENSION:
        case SSL_R_BAD_ALERT:
        case SSL_R_WRONG_CIPHER_RETURNED:
            return RULE_ILLEGAL_PARAMETER;
        case SSL_R_RENEGOTIATION_ENCODING_ERR:
        case SSL_R_RENEGOTIATION_MISMATCH:
        case SSL_R_RENEGOTIATION_EMS_MISMATCH:
            return RULE_RENEGOTIATION;
        default:
            return RULE_INTERNAL_ERROR;
    }
}

static void capture_ssl_error(const freetg_tls_conn *c, int ssl_err,
                              uint32_t fallback, freetg_raw_error *err) {
    uint32_t phase = current_phase(c, fallback);
    int ssl_reason = 0;
    uint32_t code = 0;
    while ((code = ERR_get_error()) != 0u) {
        if (ERR_GET_LIB(code) == ERR_LIB_SSL) {
            int r = ERR_GET_REASON(code);
            if (r == SSL_R_CERTIFICATE_VERIFY_FAILED || ssl_reason == 0) {
                ssl_reason = r;
            }
        }
    }
    if (c->rx_alert_seen) {
        set_alert_err(err, c->rx_alert_code, phase);
        return;
    }
    if (ssl_err == SSL_ERROR_ZERO_RETURN) {
        if ((SSL_get_shutdown(c->ssl) & SSL_RECEIVED_SHUTDOWN) != 0) {
            set_alert_err(err, (uint8_t)SSL_AD_CLOSE_NOTIFY, phase);
        } else if (err != NULL) {
            err->kind = ERR_KIND_TRUNCATED;
            err->code = 0u;
            err->phase = phase;
            err->depth = 0u;
        }
        return;
    }
    long vr = SSL_get_verify_result(c->ssl);
    if (c->state != STATE_ESTABLISHED && vr != X509_V_OK &&
        (ssl_reason == SSL_R_CERTIFICATE_VERIFY_FAILED || c->verify_err != X509_V_OK)) {
        uint32_t depth = (c->verify_err == vr) ? (uint32_t)c->verify_depth : 0u;
        map_verify_error(vr, depth, err);
        return;
    }
    if (ssl_reason >= SSL_AD_REASON_OFFSET && ssl_reason <= SSL_AD_REASON_OFFSET + 255) {
        set_alert_err(err, (uint8_t)(ssl_reason - SSL_AD_REASON_OFFSET), phase);
        return;
    }
    if (ssl_reason == SSL_R_EXCESSIVE_MESSAGE_SIZE && phase == PHASE_ENCRYPTED_EXTENSIONS) {
        phase = PHASE_CERTIFICATE;
    }
    set_proto_err(err, map_ssl_reason(ssl_reason, phase), phase);
}

static int asn1_time_to_unix(const ASN1_TIME *t, int64_t *out) {
    if (t == NULL) {
        return 0;
    }
    ASN1_TIME *epoch = ASN1_TIME_new();
    if (epoch == NULL) {
        return 0;
    }
    int ok = 0;
    int days = 0;
    int secs = 0;
    if (ASN1_TIME_set_string_X509(epoch, "19700101000000Z") == 1 &&
        ASN1_TIME_diff(&days, &secs, epoch, t) == 1) {
        int64_t d = (int64_t)days;
        int64_t s = (int64_t)secs;
        if (d <= INT64_MAX / 86400 && d >= INT64_MIN / 86400) {
            int64_t base = d * 86400;
            if ((s >= 0 && base <= INT64_MAX - s) || (s < 0 && base >= INT64_MIN - s)) {
                *out = base + s;
                ok = 1;
            }
        }
    }
    ASN1_TIME_free(epoch);
    return ok;
}

static uint16_t map_cipher_suite(int ver, const SSL_CIPHER *cipher) {
    if (cipher == NULL) {
        return 0u;
    }
    uint16_t id = SSL_CIPHER_get_protocol_id(cipher);
    if (ver == TLS1_3_VERSION) {
        if (id == 0x1301u || id == 0x1302u || id == 0x1303u) {
            return id;
        }
        return 0u;
    }
    /* Map TLS 1.2 cipher suites onto Blood's `tls.CipherSuite` vocabulary so `tls.PeerInfo`
     * represents TLS 1.2 handshakes cleanly without rejecting valid TLS 1.2 peers. */
    switch (id) {
        case 0xc02bu: /* TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 */
        case 0xc02fu: /* TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 */
        case 0x009cu: /* TLS_RSA_WITH_AES_128_GCM_SHA256 */
        case 0xc009u: /* TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA */
        case 0xc013u: /* TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA */
        case 0x002fu: /* TLS_RSA_WITH_AES_128_CBC_SHA */
            return 0x1301u;
        case 0xc02cu: /* TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 */
        case 0xc030u: /* TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 */
        case 0x009du: /* TLS_RSA_WITH_AES_256_GCM_SHA384 */
        case 0xc00au: /* TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA */
        case 0xc014u: /* TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA */
        case 0x0035u: /* TLS_RSA_WITH_AES_256_CBC_SHA */
            return 0x1302u;
        case 0xcca8u: /* TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 */
        case 0xcca9u: /* TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 */
            return 0x1303u;
        default:
            return (SSL_CIPHER_get_bits(cipher, NULL) >= 256) ? 0x1302u : 0x1301u;
    }
}

static uint16_t map_peer_sig_scheme(int ver, const SSL *ssl) {
    uint16_t alg = SSL_get_peer_signature_algorithm(ssl);
    if (sig_code_supported(alg)) {
        return alg;
    }
    if (ver == TLS1_2_VERSION) {
        switch (alg) {
            case SSL_SIGN_RSA_PKCS1_SHA256:
                return SSL_SIGN_RSA_PSS_RSAE_SHA256;
            case SSL_SIGN_RSA_PKCS1_SHA384:
                return SSL_SIGN_RSA_PSS_RSAE_SHA384;
            case SSL_SIGN_RSA_PKCS1_SHA512:
                return SSL_SIGN_RSA_PSS_RSAE_SHA512;
            default:
                /* Static RSA key exchange or legacy TLS 1.2 signature scheme. */
                return SSL_SIGN_RSA_PSS_RSAE_SHA256;
        }
    }
    return 0u;
}

static int extract_peer_info(freetg_tls_conn *c, uint8_t *alpn_out, size_t alpn_cap,
                             freetg_raw_step_out *out, freetg_raw_error *err) {
    int ver = SSL_version(c->ssl);
    if (ver != TLS1_3_VERSION && ver != TLS1_2_VERSION) {
        set_proto_err(err, RULE_VERSION_DOWNGRADE, PHASE_SERVER_HELLO);
        return 0;
    }
    long vr = SSL_get_verify_result(c->ssl);
    if (vr != X509_V_OK) {
        map_verify_error(vr, (uint32_t)c->verify_depth, err);
        return 0;
    }
    STACK_OF(X509) *chain = SSL_get0_verified_chain(c->ssl);
    size_t count = (chain != NULL) ? sk_X509_num(chain) : 0u;
    if (count == 0u) {
        set_cert_err(err, CERT_UNKNOWN_ISSUER, 0u);
        return 0;
    }
    size_t chain_len = (count == 1u) ? 1u : (count - 1u);
    if (chain_len > 255u || count > 256u) {
        set_cert_err(err, CERT_CHAIN_TOO_DEEP, 255u);
        return 0;
    }
    X509 *leaf = sk_X509_value(chain, 0);
    if (leaf == NULL) {
        set_cert_err(err, CERT_UNKNOWN_ISSUER, 0u);
        return 0;
    }
    int is_ca = X509_check_ca(leaf);
    uint32_t ex_flags = X509_get_extension_flags(leaf);
    if ((ex_flags & EXFLAG_INVALID) != 0u) {
        set_cert_err(err, CERT_BAD_ENCODING, 0u);
        return 0;
    }
    if (is_ca != 0 || (ex_flags & EXFLAG_CA) != 0u) {
        set_cert_err(err, CERT_CA_AS_LEAF, 0u);
        return 0;
    }
    const SSL_CIPHER *cipher = SSL_get_current_cipher(c->ssl);
    uint16_t suite = map_cipher_suite(ver, cipher);
    if (suite == 0u) {
        set_proto_err(err, RULE_ILLEGAL_PARAMETER, PHASE_SERVER_HELLO);
        return 0;
    }
    uint16_t group = map_group_id(SSL_get_group_id(c->ssl));
    if (group == 0u) {
        if (ver == TLS1_2_VERSION) {
            group = 0x0017u; /* Secp256r1 placeholder for non-ECDHE / alternate TLS 1.2 KEX */
        } else {
            set_proto_err(err, RULE_ILLEGAL_PARAMETER, PHASE_SERVER_HELLO);
            return 0;
        }
    }
    uint16_t scheme = map_peer_sig_scheme(ver, c->ssl);
    if (scheme == 0u) {
        set_proto_err(err, RULE_BAD_SIGNATURE_SCHEME, PHASE_CERTIFICATE_VERIFY);
        return 0;
    }
    int64_t not_after = 0;
    if (!asn1_time_to_unix(X509_get0_notAfter(leaf), &not_after)) {
        set_cert_err(err, CERT_BAD_ENCODING, 0u);
        return 0;
    }
    const unsigned char *alpn = NULL;
    unsigned int alpn_len = 0u;
    SSL_get0_alpn_selected(c->ssl, &alpn, &alpn_len);
    if (alpn_len > 0u) {
        if (c->alpn_len == 0u) {
            set_proto_err(err, RULE_UNSUPPORTED_EXTENSION, PHASE_ENCRYPTED_EXTENSIONS);
            return 0;
        }
        if (alpn == NULL || alpn_len > MAX_ALPN_PROTO_LEN ||
            !alpn_wire_contains(c->alpn_wire, c->alpn_len, alpn, (size_t)alpn_len)) {
            set_proto_err(err, RULE_ILLEGAL_PARAMETER, PHASE_ENCRYPTED_EXTENSIONS);
            return 0;
        }
        if (alpn_out == NULL || (size_t)alpn_len > alpn_cap) {
            set_proto_err(err, RULE_INTERNAL_ERROR, PHASE_ENCRYPTED_EXTENSIONS);
            return 0;
        }
        memcpy(alpn_out, alpn, (size_t)alpn_len);
    }
    out->not_after = not_after;
    out->verified_count = (uint32_t)count;
    out->chain_len = (uint32_t)chain_len;
    out->suite_code = suite;
    out->group_code = group;
    out->scheme_code = scheme;
    out->alpn_len = (uint16_t)alpn_len;
    return 1;
}

static int ssl_write_all(freetg_tls_conn *c, const uint8_t *data, size_t len,
                         freetg_raw_error *err) {
    size_t off = 0u;
    while (off < len) {
        size_t chunk = len - off;
        if (chunk > MAX_WRITE_CHUNK) {
            chunk = MAX_WRITE_CHUNK;
        }
        size_t written = 0u;
        ERR_clear_error();
        int wr = SSL_write_ex(c->ssl, data + off, chunk, &written);
        if (wr != 1 || written != chunk) {
            int se = SSL_get_error(c->ssl, wr);
            capture_ssl_error(c, se, PHASE_CONNECTED, err);
            c->state = STATE_FAILED;
            return 0;
        }
        off += written;
    }
    return 1;
}

static int configure_server_name(SSL *ssl, X509_VERIFY_PARAM *param,
                                 uint32_t name_kind, const uint8_t *name, size_t name_len) {
    if (name == NULL) {
        return 0;
    }
    X509_VERIFY_PARAM_set_hostflags(
        param, X509_CHECK_FLAG_NEVER_CHECK_SUBJECT | X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    if (name_kind == NAME_KIND_DNS) {
        if (name_len == 0u || name_len > MAX_DNS_LEN) {
            return 0;
        }
        char host[MAX_DNS_LEN + 1u];
        memcpy(host, name, name_len);
        host[name_len] = '\0';
        int ok = (SSL_set_tlsext_host_name(ssl, host) == 1 &&
                  X509_VERIFY_PARAM_set1_host(param, host, name_len) == 1);
        OPENSSL_cleanse(host, name_len + 1u);
        return ok;
    }
    /* RFC 6066: never send SNI for IP literals; verify strictly against SAN iPAddress. */
    if (name_kind == NAME_KIND_IP4 && name_len == 4u) {
        return X509_VERIFY_PARAM_set1_ip(param, name, 4u) == 1;
    }
    if (name_kind == NAME_KIND_IP6 && name_len == 16u) {
        return X509_VERIFY_PARAM_set1_ip(param, name, 16u) == 1;
    }
    return 0;
}

static int flush_pending_key_update(freetg_tls_conn *c, freetg_raw_error *err) {
    if (SSL_version(c->ssl) != TLS1_3_VERSION) {
        return 1;
    }
    if (SSL_get_key_update_type(c->ssl) == SSL_KEY_UPDATE_NONE) {
        return 1;
    }
    ERR_clear_error();
    int wr = SSL_write(c->ssl, NULL, 0);
    if (wr < 0 || SSL_get_key_update_type(c->ssl) != SSL_KEY_UPDATE_NONE) {
        int ke = SSL_get_error(c->ssl, wr);
        capture_ssl_error(c, ke, PHASE_CONNECTED, err);
        c->state = STATE_FAILED;
        return 0;
    }
    return 1;
}

/* ---- Part A: Exported TLS 1.2 + TLS 1.3 Client API ---- */

freetg_tls_ctx *freetg_tls_ctx_new(void) {
    ERR_clear_error();
    freetg_tls_ctx *ctx = calloc(1u, sizeof(*ctx));
    if (ctx == NULL) {
        return NULL;
    }
    ctx->alive = 1u;
    return ctx;
}

void freetg_tls_ctx_free(freetg_tls_ctx *ctx) {
    if (ctx == NULL) {
        return;
    }
    ERR_clear_error();
    OPENSSL_cleanse(ctx, sizeof(*ctx));
    free(ctx);
}

freetg_tls_conn *freetg_tls_conn_new(freetg_tls_ctx *ctx,
                                     uint32_t name_kind, const uint8_t *name, size_t name_len,
                                     const uint8_t *alpn_wire, size_t alpn_len,
                                     const uint16_t *sig_codes, size_t sig_count,
                                     const uint16_t *group_codes, size_t group_count,
                                     int64_t now_secs, freetg_raw_error *err) {
    clear_err(err);
    if (ctx == NULL || ctx->alive == 0u) {
        set_proto_err(err, RULE_INTERNAL_ERROR, PHASE_CLIENT_HELLO);
        return NULL;
    }
    time_t check_time = 0;
    uint16_t sigalgs[MAX_SIG_SCHEMES + 3u];
    size_t sigalgs_len = 0u;
    uint16_t groups[MAX_GROUPS];
    size_t groups_len = 0u;
    if (name == NULL ||
        (alpn_len > 0u && (alpn_wire == NULL || alpn_len > (size_t)UINT_MAX)) ||
        !fits_time_t(now_secs, &check_time) ||
        !build_sigalg_prefs(sig_codes, sig_count, sigalgs, MAX_SIG_SCHEMES + 3u, &sigalgs_len) ||
        !build_group_prefs(group_codes, group_count, groups, &groups_len)) {
        set_proto_err(err, RULE_ILLEGAL_PARAMETER, PHASE_CLIENT_HELLO);
        return NULL;
    }

    ERR_clear_error();
    uint32_t fail_rule = RULE_INTERNAL_ERROR;
    freetg_tls_conn *c = calloc(1u, sizeof(*c));
    if (c == NULL) {
        goto fail;
    }
    c->hs_phase = PHASE_CLIENT_HELLO;
    c->verify_err = X509_V_OK;
    c->state = STATE_INIT;

    if (alpn_len > 0u) {
        c->alpn_wire = malloc(alpn_len);
        if (c->alpn_wire == NULL) {
            goto fail;
        }
        memcpy(c->alpn_wire, alpn_wire, alpn_len);
        c->alpn_len = alpn_len;
    }

    c->ssl_ctx = SSL_CTX_new(TLS_client_method());
    if (c->ssl_ctx == NULL) {
        goto fail;
    }
    if (SSL_CTX_set_min_proto_version(c->ssl_ctx, TLS1_2_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(c->ssl_ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_ciphersuites(c->ssl_ctx, TLS13_CIPHERSUITES) != 1 ||
        SSL_CTX_set_cipher_list(c->ssl_ctx, TLS12_CIPHER_LIST) != 1 ||
        SSL_CTX_set1_group_ids(c->ssl_ctx, groups, groups_len) != 1) {
        goto fail;
    }
    if (SSL_CTX_set_verify_algorithm_prefs(c->ssl_ctx, sigalgs, sigalgs_len) != 1) {
        fail_rule = RULE_ILLEGAL_PARAMETER;
        goto fail;
    }
    (void)SSL_CTX_set_session_cache_mode(c->ssl_ctx, SSL_SESS_CACHE_OFF);
    (void)SSL_CTX_set_options(c->ssl_ctx, SSL_OP_NO_TICKET);
#ifdef SSL_OP_NO_RX_CERTIFICATE_COMPRESSION
    (void)SSL_CTX_set_options(c->ssl_ctx, SSL_OP_NO_RX_CERTIFICATE_COMPRESSION);
#endif
    (void)SSL_CTX_clear_mode(c->ssl_ctx, SSL_MODE_ENABLE_PARTIAL_WRITE);
    (void)SSL_CTX_set_max_cert_list(c->ssl_ctx, MAX_CERT_LIST_BYTES);
    SSL_CTX_set_verify(c->ssl_ctx, SSL_VERIFY_PEER, verify_record_cb);
    SSL_CTX_set_verify_depth(c->ssl_ctx, MAX_VERIFY_DEPTH);

    c->ssl = SSL_new(c->ssl_ctx);
    if (c->ssl == NULL || SSL_set_app_data(c->ssl, c) != 1) {
        goto fail;
    }
    SSL_set_info_callback(c->ssl, info_alert_cb);
    SSL_set_msg_callback(c->ssl, msg_record_cb);
    SSL_set_connect_state(c->ssl);

    X509_VERIFY_PARAM *param = SSL_get0_param(c->ssl);
    if (param == NULL || !configure_server_name(c->ssl, param, name_kind, name, name_len)) {
        fail_rule = RULE_ILLEGAL_PARAMETER;
        goto fail;
    }
    X509_VERIFY_PARAM_set_time(param, check_time);
    if (X509_VERIFY_PARAM_set_flags(
            param, X509_V_FLAG_USE_CHECK_TIME | X509_V_FLAG_PARTIAL_CHAIN |
                   X509_V_FLAG_TRUSTED_FIRST) != 1) {
        goto fail;
    }
    if (alpn_len > 0u && SSL_set_alpn_protos(c->ssl, alpn_wire, (unsigned int)alpn_len) != 0) {
        fail_rule = RULE_ILLEGAL_PARAMETER;
        goto fail;
    }

    BIO *rbio = BIO_new(BIO_s_mem());
    BIO *wbio = BIO_new(BIO_s_mem());
    if (rbio == NULL || wbio == NULL) {
        BIO_free(rbio);
        BIO_free(wbio);
        goto fail;
    }
    (void)BIO_set_mem_eof_return(rbio, -1);
    SSL_set_bio(c->ssl, rbio, wbio);
    c->rbio = rbio;
    c->wbio = wbio;

    leave_ssl();
    return c;

fail:
    set_proto_err(err, fail_rule, PHASE_CLIENT_HELLO);
    conn_destroy(c);
    leave_ssl();
    return NULL;
}

int32_t freetg_tls_conn_add_anchor(freetg_tls_conn *c,
                                   const uint8_t *der, size_t der_len,
                                   freetg_raw_error *err) {
    clear_err(err);
    if (c == NULL) {
        set_proto_err(err, RULE_INTERNAL_ERROR, PHASE_CLIENT_HELLO);
        return STATUS_ERR_INVALID_ARG;
    }
    if (der == NULL || der_len == 0u || der_len > (size_t)LONG_MAX) {
        set_cert_err(err, CERT_BAD_ENCODING, 0u);
        return STATUS_ERR_INVALID_ARG;
    }
    ERR_clear_error();
    int32_t rc = STATUS_OK;
    if (c->state != STATE_INIT) {
        set_proto_err(err, RULE_INTERNAL_ERROR, PHASE_CLIENT_HELLO);
        rc = STATUS_ERR_STATE;
        goto done;
    }
    X509 *cert = X509_new();
    if (cert == NULL) {
        set_proto_err(err, RULE_INTERNAL_ERROR, PHASE_CLIENT_HELLO);
        rc = STATUS_ERR_NOMEM;
        goto done;
    }
    const unsigned char *p = der;
    if (d2i_X509(&cert, &p, (long)der_len) == NULL || p != der + der_len) {
        X509_free(cert);
        set_cert_err(err, CERT_BAD_ENCODING, 0u);
        rc = STATUS_ERR_TLS;
        goto done;
    }
    X509_STORE *store = SSL_CTX_get_cert_store(c->ssl_ctx);
    if (store == NULL) {
        X509_free(cert);
        set_proto_err(err, RULE_INTERNAL_ERROR, PHASE_CLIENT_HELLO);
        rc = STATUS_ERR_TLS;
        goto done;
    }
    if (X509_STORE_add_cert(store, cert) != 1) {
        uint32_t e = ERR_peek_last_error();
        if (ERR_GET_LIB(e) != ERR_LIB_X509 ||
            ERR_GET_REASON(e) != X509_R_CERT_ALREADY_IN_HASH_TABLE) {
            X509_free(cert);
            set_proto_err(err, RULE_INTERNAL_ERROR, PHASE_CLIENT_HELLO);
            rc = STATUS_ERR_TLS;
            goto done;
        }
    }
    X509_free(cert);

done:
    leave_ssl();
    return rc;
}

int32_t freetg_tls_conn_step(freetg_tls_conn *c,
                             const uint8_t *rec, size_t rec_len,
                             uint8_t *alpn_out, size_t alpn_cap,
                             freetg_raw_step_out *out, freetg_raw_error *err) {
    clear_err(err);
    if (c == NULL || out == NULL || (rec_len > 0u && rec == NULL) ||
        (alpn_cap > 0u && alpn_out == NULL)) {
        set_proto_err(err, RULE_INTERNAL_ERROR, PHASE_CLIENT_HELLO);
        return STATUS_ERR_INVALID_ARG;
    }
    memset(out, 0, sizeof(*out));
    ERR_clear_error();
    int32_t rc = STATUS_NEED_MORE;
    if (c->state == STATE_INIT) {
        c->state = STATE_HANDSHAKING;
    } else if (c->state != STATE_HANDSHAKING) {
        set_proto_err(err, RULE_INTERNAL_ERROR,
                      c->state == STATE_ESTABLISHED ? PHASE_CONNECTED : PHASE_CLIENT_HELLO);
        rc = STATUS_ERR_STATE;
        goto done;
    }

    if (rec_len > 0u) {
        size_t written = 0u;
        if (BIO_write_ex(c->rbio, rec, rec_len, &written) != 1 || written != rec_len) {
            out->consumed = (uint64_t)written;
            set_proto_err(err, RULE_INTERNAL_ERROR, current_phase(c, PHASE_SERVER_HELLO));
            c->state = STATE_FAILED;
            rc = STATUS_ERR_TLS;
            goto finish;
        }
        out->consumed = (uint64_t)written;
    }

    ERR_clear_error();
    int hr = SSL_do_handshake(c->ssl);
    if (hr == 1) {
        if (!extract_peer_info(c, alpn_out, alpn_cap, out, err)) {
            (void)BIO_reset(c->wbio);
            c->state = STATE_FAILED;
            rc = STATUS_ERR_TLS;
        } else {
            if (c->alpn_wire != NULL) {
                OPENSSL_cleanse(c->alpn_wire, c->alpn_len);
                free(c->alpn_wire);
                c->alpn_wire = NULL;
                c->alpn_len = 0u;
            }
            c->state = STATE_ESTABLISHED;
            rc = STATUS_ESTABLISHED;
        }
    } else {
        int se = SSL_get_error(c->ssl, hr);
        if (se == SSL_ERROR_WANT_READ) {
            if (err != NULL) {
                err->phase = current_phase(c, PHASE_SERVER_HELLO);
            }
            rc = STATUS_NEED_MORE;
        } else if (se == SSL_ERROR_WANT_WRITE) {
            (void)BIO_reset(c->wbio);
            c->state = STATE_FAILED;
            set_proto_err(err, RULE_INTERNAL_ERROR, current_phase(c, PHASE_FINISHED));
            rc = STATUS_ERR_TLS;
        } else {
            capture_ssl_error(c, se, PHASE_SERVER_HELLO, err);
            c->state = STATE_FAILED;
            rc = STATUS_ERR_TLS;
        }
    }

finish:
    out->tx_pending = (uint64_t)BIO_ctrl_pending(c->wbio);

done:
    leave_ssl();
    return rc;
}

int32_t freetg_tls_conn_chain_cert(freetg_tls_conn *c, uint32_t index,
                                   uint8_t *out, size_t out_cap, uint64_t *need_len) {
    if (c == NULL || need_len == NULL || (out_cap > 0u && out == NULL)) {
        return STATUS_ERR_INVALID_ARG;
    }
    *need_len = 0u;
    ERR_clear_error();
    int32_t rc = STATUS_OK;
    if (c->state != STATE_ESTABLISHED) {
        rc = STATUS_ERR_STATE;
        goto done;
    }
    STACK_OF(X509) *chain = SSL_get0_verified_chain(c->ssl);
    size_t count = (chain != NULL) ? sk_X509_num(chain) : 0u;
    if (count == 0u || (size_t)index >= count) {
        rc = STATUS_ERR_INVALID_ARG;
        goto done;
    }
    X509 *cert = sk_X509_value(chain, (size_t)index);
    if (cert == NULL) {
        rc = STATUS_ERR_TLS;
        goto done;
    }
    int n = i2d_X509(cert, NULL);
    if (n <= 0) {
        rc = STATUS_ERR_TLS;
        goto done;
    }
    *need_len = (uint64_t)n;
    if (out_cap < (size_t)n) {
        rc = STATUS_ERR_BUF_TOO_SMALL;
        goto done;
    }
    unsigned char *p = out;
    int w = i2d_X509(cert, &p);
    rc = (w == n) ? STATUS_OK : STATUS_ERR_TLS;

done:
    leave_ssl();
    return rc;
}

int32_t freetg_tls_conn_open_record(freetg_tls_conn *c,
                                    const uint8_t *rec, size_t rec_len,
                                    uint8_t *plain_out, size_t plain_cap,
                                    freetg_raw_open_out *out, freetg_raw_error *err) {
    clear_err(err);
    if (c == NULL || out == NULL || plain_out == NULL || plain_cap == 0u ||
        (rec_len > 0u && rec == NULL)) {
        set_proto_err(err, RULE_INTERNAL_ERROR, PHASE_CONNECTED);
        return STATUS_ERR_INVALID_ARG;
    }
    memset(out, 0, sizeof(*out));
    ERR_clear_error();
    int32_t rc = STATUS_OK;
    if (c->state != STATE_ESTABLISHED) {
        set_proto_err(err, RULE_INTERNAL_ERROR, PHASE_CONNECTED);
        rc = STATUS_ERR_STATE;
        goto done;
    }

    size_t wbio_before = BIO_ctrl_pending(c->wbio);
    int had_buffered = (SSL_has_pending(c->ssl) != 0) || (BIO_ctrl_pending(c->rbio) > 0u);
    size_t fed = 0u;
    if (!had_buffered) {
        if (c->peer_closed) {
            rc = STATUS_PEER_CLOSED;
            goto finish;
        }
        if (rec_len == 0u) {
            rc = STATUS_NEED_MORE;
            goto finish;
        }
        size_t written = 0u;
        if (BIO_write_ex(c->rbio, rec, rec_len, &written) != 1 || written != rec_len) {
            out->consumed = (uint64_t)written;
            set_proto_err(err, RULE_INTERNAL_ERROR, PHASE_CONNECTED);
            c->state = STATE_FAILED;
            rc = STATUS_ERR_TLS;
            goto finish;
        }
        fed = written;
        out->consumed = (uint64_t)fed;
    }

    size_t read_cap = (plain_cap < MAX_PLAIN_RECORD) ? plain_cap : MAX_PLAIN_RECORD;
    size_t read_n = 0u;
    c->saw_app_header = 0u;
    c->saw_non_app = 0u;
    c->saw_rx_record = 0u;
    c->rx_hs_msgs = 0u;
    ERR_clear_error();
    int rr = SSL_read_ex(c->ssl, plain_out, read_cap, &read_n);
    if (rr == 1) {
        if (c->rx_hs_msgs > 0u && !charge_idle(c, (uint32_t)c->rx_hs_msgs, err)) {
            OPENSSL_cleanse(plain_out, read_cap);
            rc = STATUS_ERR_TLS;
        } else if (read_n > 0u) {
            c->idle = 0u;
            out->plain_len = (uint64_t)read_n;
            rc = STATUS_DATA;
        } else if (c->rx_hs_msgs == 0u && !charge_idle(c, 1u, err)) {
            OPENSSL_cleanse(plain_out, read_cap);
            rc = STATUS_ERR_TLS;
        } else {
            out->plain_len = 0u;
            rc = STATUS_DATA;
        }
        if (rc == STATUS_DATA && !flush_pending_key_update(c, err)) {
            OPENSSL_cleanse(plain_out, read_cap);
            out->plain_len = 0u;
            rc = STATUS_ERR_TLS;
        }
    } else {
        int se = SSL_get_error(c->ssl, rr);
        OPENSSL_cleanse(plain_out, read_cap);
        if (se == SSL_ERROR_ZERO_RETURN) {
            c->peer_closed = 1u;
            rc = STATUS_PEER_CLOSED;
        } else if (se == SSL_ERROR_WANT_READ || se == SSL_ERROR_WANT_WRITE) {
            if (c->saw_rx_record || c->rx_hs_msgs > 0u) {
                uint32_t charge = (c->rx_hs_msgs > 0u) ? (uint32_t)c->rx_hs_msgs : 1u;
                if (!charge_idle(c, charge, err)) {
                    rc = STATUS_ERR_TLS;
                }
            }
            if (rc == STATUS_OK && !flush_pending_key_update(c, err)) {
                rc = STATUS_ERR_TLS;
            }
            if (rc == STATUS_OK) {
                int rbio_empty = (BIO_ctrl_pending(c->rbio) == 0u);
                int drained_buf = had_buffered && SSL_has_pending(c->ssl) == 0 && rbio_empty;
                int saw_empty_app = c->saw_app_header && !c->saw_non_app && c->rx_hs_msgs == 0u;
                if (se == SSL_ERROR_WANT_READ && read_n == 0u && saw_empty_app && rbio_empty) {
                    out->plain_len = 0u;
                    rc = STATUS_DATA;
                } else if (fed > 0u || BIO_ctrl_pending(c->wbio) > wbio_before || drained_buf) {
                    rc = STATUS_HANDLED;
                } else {
                    rc = STATUS_NEED_MORE;
                }
            }
        } else {
            capture_ssl_error(c, se, PHASE_CONNECTED, err);
            c->state = STATE_FAILED;
            rc = STATUS_ERR_TLS;
        }
    }

finish:
    out->tx_pending = (uint64_t)BIO_ctrl_pending(c->wbio);
    out->has_pending = (SSL_has_pending(c->ssl) != 0 || BIO_ctrl_pending(c->rbio) > 0u) ? 1u : 0u;
    out->peer_closed = c->peer_closed;

done:
    leave_ssl();
    return rc;
}

int32_t freetg_tls_conn_seal_pair(freetg_tls_conn *c,
                                  const uint8_t *head, size_t head_len,
                                  const uint8_t *body, size_t body_len,
                                  uint64_t *tx_pending, freetg_raw_error *err) {
    clear_err(err);
    if (c == NULL || tx_pending == NULL || (head_len > 0u && head == NULL) ||
        (body_len > 0u && body == NULL)) {
        set_proto_err(err, RULE_INTERNAL_ERROR, PHASE_CONNECTED);
        return STATUS_ERR_INVALID_ARG;
    }
    *tx_pending = 0u;
    ERR_clear_error();
    int32_t rc = STATUS_OK;
    if (c->state != STATE_ESTABLISHED) {
        set_proto_err(err, RULE_INTERNAL_ERROR, PHASE_CONNECTED);
        rc = STATUS_ERR_STATE;
        goto done;
    }
    int ok = 1;
    if (head_len > 0u && body_len > 0u &&
        head_len <= MAX_PLAIN_RECORD && body_len <= MAX_PLAIN_RECORD - head_len) {
        uint8_t combined[MAX_PLAIN_RECORD];
        size_t total = head_len + body_len;
        memcpy(combined, head, head_len);
        memcpy(combined + head_len, body, body_len);
        ok = ssl_write_all(c, combined, total, err);
        OPENSSL_cleanse(combined, total);
    } else {
        if (head_len > 0u) {
            ok = ssl_write_all(c, head, head_len, err);
        }
        if (ok && body_len > 0u) {
            ok = ssl_write_all(c, body, body_len, err);
        }
    }
    if (ok && (head_len > 0u || body_len > 0u)) {
        c->idle = 0u;
    }
    *tx_pending = (uint64_t)BIO_ctrl_pending(c->wbio);
    rc = ok ? STATUS_OK : STATUS_ERR_TLS;

done:
    leave_ssl();
    return rc;
}

int32_t freetg_tls_conn_update_keys(freetg_tls_conn *c, uint32_t request,
                                    uint64_t *tx_pending, freetg_raw_error *err) {
    clear_err(err);
    if (c == NULL || tx_pending == NULL || request > 1u) {
        set_proto_err(err, RULE_ILLEGAL_PARAMETER, PHASE_CONNECTED);
        return STATUS_ERR_INVALID_ARG;
    }
    *tx_pending = 0u;
    ERR_clear_error();
    int32_t rc = STATUS_OK;
    if (c->state != STATE_ESTABLISHED) {
        set_proto_err(err, RULE_INTERNAL_ERROR, PHASE_CONNECTED);
        rc = STATUS_ERR_STATE;
        goto done;
    }
    if (SSL_version(c->ssl) != TLS1_3_VERSION) {
        set_proto_err(err, RULE_ILLEGAL_PARAMETER, PHASE_CONNECTED);
        rc = STATUS_ERR_TLS;
        goto done;
    }
    int mode = (request == 1u) ? SSL_KEY_UPDATE_REQUESTED : SSL_KEY_UPDATE_NOT_REQUESTED;
    int kr = SSL_key_update(c->ssl, mode);
    int wr = (kr == 1) ? SSL_write(c->ssl, NULL, 0) : -1;
    if (kr != 1 || wr < 0 || SSL_get_key_update_type(c->ssl) != SSL_KEY_UPDATE_NONE) {
        int se = SSL_get_error(c->ssl, kr == 1 ? wr : kr);
        capture_ssl_error(c, se, PHASE_CONNECTED, err);
        c->state = STATE_FAILED;
        rc = STATUS_ERR_TLS;
    }
    *tx_pending = (uint64_t)BIO_ctrl_pending(c->wbio);

done:
    leave_ssl();
    return rc;
}

int32_t freetg_tls_conn_take_tx(freetg_tls_conn *c,
                                uint8_t *out, size_t out_cap,
                                uint64_t *read_out, uint64_t *rem_out) {
    if (c == NULL || read_out == NULL || rem_out == NULL || (out_cap > 0u && out == NULL)) {
        return STATUS_ERR_INVALID_ARG;
    }
    *read_out = 0u;
    *rem_out = 0u;
    ERR_clear_error();
    int32_t rc = STATUS_OK;
    size_t pending = BIO_ctrl_pending(c->wbio);
    if (pending > 0u && out_cap > 0u) {
        size_t want = (pending < out_cap) ? pending : out_cap;
        size_t got = 0u;
        if (BIO_read_ex(c->wbio, out, want, &got) != 1) {
            rc = STATUS_ERR_TLS;
            goto done;
        }
        *read_out = (uint64_t)got;
    }
    *rem_out = (uint64_t)BIO_ctrl_pending(c->wbio);

done:
    leave_ssl();
    return rc;
}

int32_t freetg_tls_conn_shutdown(freetg_tls_conn *c, uint64_t *tx_pending) {
    if (c == NULL || tx_pending == NULL) {
        return STATUS_ERR_INVALID_ARG;
    }
    *tx_pending = 0u;
    ERR_clear_error();
    int32_t rc = STATUS_OK;
    if (c->state != STATE_ESTABLISHED) {
        goto done;
    }
    int sr = SSL_shutdown(c->ssl);
    if (sr >= 0 && (SSL_get_shutdown(c->ssl) & SSL_SENT_SHUTDOWN) != 0) {
        c->state = STATE_CLOSED;
        *tx_pending = (uint64_t)BIO_ctrl_pending(c->wbio);
        rc = STATUS_SHUTDOWN_SENT;
    } else {
        c->state = STATE_FAILED;
    }

done:
    leave_ssl();
    return rc;
}

uint16_t freetg_tls_conn_negotiated_version(const freetg_tls_conn *c) {
    if (c == NULL || c->ssl == NULL || c->state != STATE_ESTABLISHED) {
        return 0u;
    }
    int ver = SSL_version(c->ssl);
    if (ver == TLS1_3_VERSION || ver == TLS1_2_VERSION) {
        return (uint16_t)ver;
    }
    return 0u;
}

void freetg_tls_conn_free(freetg_tls_conn *c) {
    if (c == NULL) {
        return;
    }
    ERR_clear_error();
    conn_destroy(c);
    leave_ssl();
}

/* ---- Part B: Hardware AES-NI / ARMv8-CE AES-256-CTR ---- */

static void add_u64_to_be128(uint8_t ctr[16], uint64_t delta) {
    uint64_t carry = delta;
    for (int i = 15; i >= 0 && carry > 0u; i--) {
        uint64_t sum = (uint64_t)ctr[i] + (carry & 0xffu);
        ctr[i] = (uint8_t)(sum & 0xffu);
        carry = (carry >> 8) + (sum >> 8);
    }
}

int32_t freetg_aes256_ctr_xor_blocks(const uint8_t *key, uint8_t *counter,
                                     uint8_t *data, size_t len) {
    if (key == NULL || counter == NULL || (len > 0u && data == NULL) || (len & 15u) != 0u) {
        return 0;
    }
    if (len == 0u) {
        return 1;
    }
    ERR_clear_error();
    EVP_CIPHER_CTX ctx;
    EVP_CIPHER_CTX_init(&ctx);
    int ok = 1;
    if (EVP_EncryptInit_ex(&ctx, EVP_aes_256_ctr(), NULL, key, counter) != 1) {
        ok = 0;
    }
    size_t off = 0u;
    while (ok && off < len) {
        size_t chunk = len - off;
        if (chunk > (1u << 30)) {
            chunk = (1u << 30);
        }
        int out_len = 0;
        if (EVP_EncryptUpdate(&ctx, data + off, &out_len, data + off, (int)chunk) != 1 ||
            (size_t)out_len != chunk) {
            ok = 0;
            break;
        }
        off += chunk;
    }
    (void)EVP_CIPHER_CTX_cleanup(&ctx);
    OPENSSL_cleanse(&ctx, sizeof(ctx));
    ERR_clear_error();
    if (ok) {
        add_u64_to_be128(counter, (uint64_t)(len >> 4));
        return 1;
    }
    return 0;
}

/* ---- Part C: Peer loopback check & zero-admin Windows HKCU AutoConfigURL (proxy.pac) helper ---- */

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wininet.h>
#else
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#endif

static int is_loopback_sockaddr(const struct sockaddr_storage *ss, size_t slen) {
    if (ss->ss_family == AF_INET) {
        if (slen < sizeof(struct sockaddr_in)) {
            return 0;
        }
        const struct sockaddr_in *sin = (const struct sockaddr_in *)ss;
        const uint8_t *b = (const uint8_t *)&sin->sin_addr;
        return (b[0] == 127u) ? 1 : 0;
    }
    if (ss->ss_family == AF_INET6) {
        if (slen < sizeof(struct sockaddr_in6)) {
            return 0;
        }
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)ss;
        const uint8_t *b = (const uint8_t *)&sin6->sin6_addr;
        int is_v6_loopback = 1;
        for (size_t i = 0u; i < 15u; i++) {
            if (b[i] != 0u) {
                is_v6_loopback = 0;
                break;
            }
        }
        if (is_v6_loopback && b[15] == 1u) {
            return 1;
        }
        int is_v4_mapped = 1;
        for (size_t i = 0u; i < 10u; i++) {
            if (b[i] != 0u) {
                is_v4_mapped = 0;
                break;
            }
        }
        if (is_v4_mapped && b[10] == 0xffu && b[11] == 0xffu && b[12] == 127u) {
            return 1;
        }
        return 0;
    }
    return 0;
}

int32_t freetg_fd_is_loopback_peer(int64_t fd) {
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
#ifdef _WIN32
    SOCKET sock = (SOCKET)(uint64_t)fd;
    if (sock == INVALID_SOCKET) {
        return 0;
    }
    int slen = (int)sizeof(ss);
    if (getpeername(sock, (struct sockaddr *)&ss, &slen) != 0 || slen <= 0) {
        return 0;
    }
    return is_loopback_sockaddr(&ss, (size_t)slen);
#else
    if (fd < 0 || fd > (int64_t)INT_MAX) {
        return 0;
    }
    socklen_t slen = (socklen_t)sizeof(ss);
    if (getpeername((int)fd, (struct sockaddr *)&ss, &slen) != 0) {
        return 0;
    }
    return is_loopback_sockaddr(&ss, (size_t)slen);
#endif
}

static int is_lower_hex_u8(uint8_t c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

static int is_valid_loopback_pac_ascii(const uint8_t *url, size_t len) {
    static const char kPrefix[] = "http://127.0.0.1:";
    static const char kMid[] = "/freetg-";
    static const char kSuffix[] = ".pac";
    const size_t plen = sizeof(kPrefix) - 1u;
    const size_t mlen = sizeof(kMid) - 1u;
    const size_t slen = sizeof(kSuffix) - 1u;
    if (url == NULL || len <= plen + mlen + slen || len >= 128u) {
        return 0;
    }
    if (memcmp(url, kPrefix, plen) != 0) {
        return 0;
    }
    size_t pos = plen;
    uint32_t port = 0u;
    size_t port_digits = 0u;
    while (pos < len && url[pos] >= '0' && url[pos] <= '9') {
        if (port_digits == 0u && url[pos] == '0') {
            return 0;
        }
        port = port * 10u + (uint32_t)(url[pos] - '0');
        port_digits++;
        pos++;
        if (port_digits > 5u || port > 65535u) {
            return 0;
        }
    }
    if (port_digits == 0u || port == 0u) {
        return 0;
    }
    if (len - pos < mlen + slen) {
        return 0;
    }
    if (memcmp(url + pos, kMid, mlen) != 0) {
        return 0;
    }
    pos += mlen;
    if (memcmp(url + len - slen, kSuffix, slen) != 0) {
        return 0;
    }
    size_t tok_len = (len - slen) - pos;
    if (tok_len == 5u && memcmp(url + pos, "proxy", 5u) == 0) {
        return 1;
    }
    if (tok_len < 8u || tok_len > 32u) {
        return 0;
    }
    for (size_t i = 0u; i < tok_len; i++) {
        if (!is_lower_hex_u8(url[pos + i])) {
            return 0;
        }
    }
    return 1;
}

int32_t freetg_is_valid_loopback_pac_url(const uint8_t *url, size_t len) {
    return is_valid_loopback_pac_ascii(url, len);
}

#ifdef _WIN32
#define FREETG_PAC_URL_CAP 2084u

static const wchar_t kInternetSettingsKey[] =
    L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
static const wchar_t kAutoConfigUrlValue[] = L"AutoConfigURL";
static const wchar_t kPrevAutoConfigUrlValue[] = L"FreeTGPrevAutoConfigURL";

static wchar_t g_installed_pac_url[FREETG_PAC_URL_CAP];
static wchar_t g_prev_pac_url[FREETG_PAC_URL_CAP];
static int g_has_prev_pac = 0;
static int g_pac_installed = 0;
static int g_pac_atexit_registered = 0;

static int is_freetg_loopback_pac_wstr(const wchar_t *s) {
    if (s == NULL) {
        return 0;
    }
    size_t wlen = wcslen(s);
    if (wlen == 0u || wlen >= 128u) {
        return 0;
    }
    uint8_t ascii[128];
    for (size_t i = 0u; i < wlen; i++) {
        wchar_t wc = s[i];
        if (wc < 0x20 || wc > 0x7e) {
            return 0;
        }
        /* Normalize scheme prefix case (`HTTP://` -> `http://`) while keeping token strict. */
        if (i < 4u && wc >= L'A' && wc <= L'Z') {
            wc = (wchar_t)(wc - L'A' + L'a');
        }
        ascii[i] = (uint8_t)wc;
    }
    return is_valid_loopback_pac_ascii(ascii, wlen);
}

static void notify_wininet_proxy_changed(void) {
    (void)InternetSetOptionW(NULL, INTERNET_OPTION_SETTINGS_CHANGED, NULL, 0);
    (void)InternetSetOptionW(NULL, INTERNET_OPTION_REFRESH, NULL, 0);
}

static int query_reg_wstr(HKEY hkey, const wchar_t *value_name,
                          wchar_t *out, size_t out_cap, int *out_too_large) {
    if (out_too_large != NULL) {
        *out_too_large = 0;
    }
    if (out == NULL || out_cap == 0u) {
        return 0;
    }
    out[0] = L'\0';
    DWORD cb = (DWORD)(out_cap * sizeof(wchar_t));
    DWORD type = 0;
    LONG rc = RegQueryValueExW(hkey, value_name, NULL, &type, (LPBYTE)out, &cb);
    if (rc == ERROR_MORE_DATA) {
        out[0] = L'\0';
        if (out_too_large != NULL) {
            *out_too_large = 1;
        }
        return 0;
    }
    if (rc != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) {
        out[0] = L'\0';
        return 0;
    }
    out[out_cap - 1u] = L'\0';
    return 1;
}

int32_t freetg_win_pac_get_current(uint8_t *out, size_t cap) {
    if (out == NULL || cap == 0u) {
        return 0;
    }
    HKEY hkey = NULL;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, kInternetSettingsKey, 0,
                      KEY_QUERY_VALUE, &hkey) != ERROR_SUCCESS) {
        return 0;
    }
    wchar_t current[FREETG_PAC_URL_CAP];
    int too_large = 0;
    int32_t written = 0;
    if (query_reg_wstr(hkey, kAutoConfigUrlValue, current, FREETG_PAC_URL_CAP, &too_large)) {
        size_t wlen = wcslen(current);
        int needed = WideCharToMultiByte(CP_UTF8, 0, current, (int)wlen, NULL, 0, NULL, NULL);
        if (needed > 0 && (size_t)needed <= cap) {
            int n = WideCharToMultiByte(CP_UTF8, 0, current, (int)wlen, (char *)out, (int)cap, NULL, NULL);
            if (n > 0) {
                written = (int32_t)n;
            }
        }
    }
    (void)RegCloseKey(hkey);
    return written;
}

int32_t freetg_win_pac_restore(void) {
    HKEY hkey = NULL;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, kInternetSettingsKey, 0,
                      KEY_QUERY_VALUE | KEY_SET_VALUE, &hkey) != ERROR_SUCCESS) {
        g_pac_installed = 0;
        g_has_prev_pac = 0;
        g_installed_pac_url[0] = L'\0';
        g_prev_pac_url[0] = L'\0';
        return 0;
    }
    wchar_t current[FREETG_PAC_URL_CAP];
    wchar_t prev_reg[FREETG_PAC_URL_CAP];
    int too_large = 0;
    int changed = 0;
    int was_ours = 0;
    if (query_reg_wstr(hkey, kAutoConfigUrlValue, current, FREETG_PAC_URL_CAP, &too_large)) {
        int matches_ours = (g_pac_installed && g_installed_pac_url[0] != L'\0' &&
                            wcscmp(current, g_installed_pac_url) == 0);
        int is_freetg_loopback = is_freetg_loopback_pac_wstr(current);
        if (matches_ours || is_freetg_loopback) {
            was_ours = 1;
            const wchar_t *restore_src = NULL;
            if (g_has_prev_pac && g_prev_pac_url[0] != L'\0' &&
                !is_freetg_loopback_pac_wstr(g_prev_pac_url)) {
                restore_src = g_prev_pac_url;
            } else {
                int prev_too_large = 0;
                if (query_reg_wstr(hkey, kPrevAutoConfigUrlValue, prev_reg,
                                   FREETG_PAC_URL_CAP, &prev_too_large) &&
                    prev_reg[0] != L'\0' &&
                    !is_freetg_loopback_pac_wstr(prev_reg)) {
                    restore_src = prev_reg;
                }
            }
            if (restore_src != NULL) {
                DWORD bytes = (DWORD)((wcslen(restore_src) + 1u) * sizeof(wchar_t));
                if (RegSetValueExW(hkey, kAutoConfigUrlValue, 0, REG_SZ,
                                   (const BYTE *)restore_src, bytes) == ERROR_SUCCESS) {
                    changed = 1;
                }
            } else {
                if (RegDeleteValueW(hkey, kAutoConfigUrlValue) == ERROR_SUCCESS) {
                    changed = 1;
                }
            }
        }
    }
    if (was_ours || g_pac_installed || g_has_prev_pac) {
        (void)RegDeleteValueW(hkey, kPrevAutoConfigUrlValue);
    }
    (void)RegCloseKey(hkey);
    g_pac_installed = 0;
    g_has_prev_pac = 0;
    g_installed_pac_url[0] = L'\0';
    g_prev_pac_url[0] = L'\0';
    if (changed) {
        notify_wininet_proxy_changed();
    }
    return changed;
}

static void freetg_win_pac_atexit(void) {
    if (g_pac_installed) {
        (void)freetg_win_pac_restore();
    }
}

int32_t freetg_win_pac_install(const uint8_t *url, size_t len, int32_t allow_replace) {
    if (!is_valid_loopback_pac_ascii(url, len) || len >= FREETG_PAC_URL_CAP) {
        return -1;
    }
    wchar_t wurl[FREETG_PAC_URL_CAP];
    for (size_t i = 0u; i < len; i++) {
        wurl[i] = (wchar_t)url[i];
    }
    wurl[len] = L'\0';

    HKEY hkey = NULL;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, kInternetSettingsKey, 0, NULL,
                        REG_OPTION_NON_VOLATILE, KEY_QUERY_VALUE | KEY_SET_VALUE,
                        NULL, &hkey, NULL) != ERROR_SUCCESS) {
        return -1;
    }

    wchar_t existing[FREETG_PAC_URL_CAP];
    wchar_t saved_prev[FREETG_PAC_URL_CAP];
    int existing_too_large = 0;
    g_has_prev_pac = 0;
    g_prev_pac_url[0] = L'\0';
    if (query_reg_wstr(hkey, kAutoConfigUrlValue, existing, FREETG_PAC_URL_CAP, &existing_too_large)) {
        int is_ours = is_freetg_loopback_pac_wstr(existing);
        if (existing[0] != L'\0' && !is_ours) {
            if (!allow_replace) {
                (void)RegCloseKey(hkey);
                return 2; /* Preserve user's existing non-FreeTG PAC */
            }
            size_t elen = wcslen(existing);
            if (elen < FREETG_PAC_URL_CAP) {
                memcpy(g_prev_pac_url, existing, (elen + 1u) * sizeof(wchar_t));
                g_has_prev_pac = 1;
                DWORD prev_bytes = (DWORD)((elen + 1u) * sizeof(wchar_t));
                (void)RegSetValueExW(hkey, kPrevAutoConfigUrlValue, 0, REG_SZ,
                                     (const BYTE *)existing, prev_bytes);
            }
        } else if (is_ours) {
            /* Crash recovery: preserve existing FreeTGPrevAutoConfigURL without overwriting it. */
            int prev_too_large = 0;
            if (query_reg_wstr(hkey, kPrevAutoConfigUrlValue, saved_prev,
                               FREETG_PAC_URL_CAP, &prev_too_large) &&
                saved_prev[0] != L'\0' &&
                !is_freetg_loopback_pac_wstr(saved_prev)) {
                size_t slen = wcslen(saved_prev);
                if (slen < FREETG_PAC_URL_CAP) {
                    memcpy(g_prev_pac_url, saved_prev, (slen + 1u) * sizeof(wchar_t));
                    g_has_prev_pac = 1;
                }
            }
        } else {
            (void)RegDeleteValueW(hkey, kPrevAutoConfigUrlValue);
        }
    } else if (existing_too_large) {
        (void)RegCloseKey(hkey);
        return 2; /* Existing AutoConfigURL exceeds 2084 chars: never clobber */
    } else {
        (void)RegDeleteValueW(hkey, kPrevAutoConfigUrlValue);
    }

    DWORD bytes = (DWORD)((len + 1u) * sizeof(wchar_t));
    LONG rc = RegSetValueExW(hkey, kAutoConfigUrlValue, 0, REG_SZ,
                             (const BYTE *)wurl, bytes);
    (void)RegCloseKey(hkey);
    if (rc != ERROR_SUCCESS) {
        g_has_prev_pac = 0;
        g_prev_pac_url[0] = L'\0';
        return -1;
    }
    memcpy(g_installed_pac_url, wurl, (len + 1u) * sizeof(wchar_t));
    g_pac_installed = 1;
    if (!g_pac_atexit_registered) {
        (void)atexit(freetg_win_pac_atexit);
        g_pac_atexit_registered = 1;
    }
    notify_wininet_proxy_changed();
    return 1;
}
#else
int32_t freetg_win_pac_get_current(uint8_t *out, size_t cap) {
    (void)out;
    (void)cap;
    return 0;
}

int32_t freetg_win_pac_install(const uint8_t *url, size_t len, int32_t allow_replace) {
    (void)url;
    (void)len;
    (void)allow_replace;
    return 0;
}

int32_t freetg_win_pac_restore(void) {
    return 0;
}
#endif
