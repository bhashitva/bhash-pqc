#define _POSIX_C_SOURCE 200809L
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if OPENSSL_VERSION_MAJOR != 3 || OPENSSL_VERSION_MINOR != 5
#error This baseline requires OpenSSL 3.5
#endif

enum operation { KEYGEN, ENCAPSULATE, DECAPSULATE, SIGN, VERIFY };
struct view { unsigned char *data; size_t length; };
struct algorithm {
    const char *name;
    const char *seed_parameter;
    size_t public_size;
    size_t private_size;
};

static const struct algorithm algorithms[] = {
    {"ML-KEM-768", OSSL_PKEY_PARAM_ML_KEM_SEED, 1184, 2400},
    {"ML-DSA-65", OSSL_PKEY_PARAM_ML_DSA_SEED, 1952, 4032},
    {"SLH-DSA-SHA2-128s", OSSL_PKEY_PARAM_SLH_DSA_SEED, 32, 64},
};

static void fail(const char *message)
{
    fprintf(stderr, "%s\n", message);
    ERR_print_errors_fp(stderr);
    exit(EXIT_FAILURE);
}

static OSSL_PARAM octets(const char *key, struct view value)
{
    return OSSL_PARAM_construct_octet_string(key, value.data, value.length);
}

static size_t generate(const struct algorithm *alg, struct view seed, unsigned char *out)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, alg->name, "provider=default");
    EVP_PKEY *key = NULL;
    size_t public_size = 0, private_size = 0;
    OSSL_PARAM params[] = {octets(alg->seed_parameter, seed), OSSL_PARAM_construct_end()};
    if (!ctx || EVP_PKEY_keygen_init(ctx) <= 0 ||
        EVP_PKEY_CTX_set_params(ctx, params) <= 0 || EVP_PKEY_keygen(ctx, &key) <= 0 ||
        EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, out,
                                       alg->public_size, &public_size) <= 0 ||
        EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PRIV_KEY, out + public_size,
                                       alg->private_size, &private_size) <= 0 ||
        public_size != alg->public_size || private_size != alg->private_size)
        fail("OpenSSL key generation failed");
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(ctx);
    return public_size + private_size;
}

static EVP_PKEY *import_key(const struct algorithm *alg, struct view raw, int use_private)
{
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, alg->name, "provider=default");
    OSSL_PARAM params[] = {
        octets(use_private ? OSSL_PKEY_PARAM_PRIV_KEY : OSSL_PKEY_PARAM_PUB_KEY, raw),
        OSSL_PARAM_construct_end()
    };
    if (!ctx || EVP_PKEY_fromdata_init(ctx) <= 0 ||
        EVP_PKEY_fromdata(ctx, &key, use_private ? EVP_PKEY_KEYPAIR :
                         EVP_PKEY_PUBLIC_KEY, params) <= 0)
        fail("OpenSSL key import failed");
    EVP_PKEY_CTX_free(ctx);
    return key;
}

static size_t kem(EVP_PKEY_CTX *ctx, enum operation op, struct view input, unsigned char *out)
{
    size_t secret_size = 32;
    if (op == ENCAPSULATE) {
        size_t ciphertext_size = 1088;
        OSSL_PARAM params[] = {octets(OSSL_KEM_PARAM_IKME, input), OSSL_PARAM_construct_end()};
        if (EVP_PKEY_encapsulate_init(ctx, params) <= 0 ||
            EVP_PKEY_encapsulate(ctx, out, &ciphertext_size, out + 1088, &secret_size) <= 0 ||
            ciphertext_size != 1088 || secret_size != 32)
            fail("OpenSSL encapsulation failed");
        return ciphertext_size + secret_size;
    }
    if (EVP_PKEY_decapsulate_init(ctx, NULL) <= 0 ||
        EVP_PKEY_decapsulate(ctx, out, &secret_size, input.data, input.length) <= 0 ||
        secret_size != 32)
        fail("OpenSSL decapsulation failed");
    return secret_size;
}

static size_t signature(EVP_PKEY_CTX *ctx, const struct algorithm *alg, enum operation op,
                        const struct view fields[4], unsigned char *out)
{
    EVP_SIGNATURE *method = EVP_SIGNATURE_fetch(NULL, alg->name, "provider=default");
    int deterministic = 1;
    OSSL_PARAM params[3] = {octets(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, fields[2]),
                           OSSL_PARAM_construct_end(), OSSL_PARAM_construct_end()};
    size_t length = 7856;
    if (!method)
        fail("OpenSSL signature method unavailable");
    if (op == VERIFY) {
        if (EVP_PKEY_verify_message_init(ctx, method, params) <= 0 ||
            EVP_PKEY_verify(ctx, fields[3].data, fields[3].length,
                            fields[1].data, fields[1].length) != 1)
            fail("OpenSSL verification of a valid vector failed");
        out[0] = 1;
        length = 1;
    } else {
        params[1] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &deterministic);
        if (EVP_PKEY_sign_message_init(ctx, method, params) <= 0 ||
            EVP_PKEY_sign(ctx, out, &length, fields[1].data, fields[1].length) <= 0)
            fail("OpenSSL signing failed");
    }
    EVP_SIGNATURE_free(method);
    return length;
}

static size_t run(const struct algorithm *alg, enum operation op,
                  const struct view fields[4], unsigned char *out)
{
    if (op == KEYGEN)
        return generate(alg, fields[0], out);
    EVP_PKEY *key = import_key(alg, fields[0], op == DECAPSULATE || op == SIGN);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, "provider=default");
    if (!ctx)
        fail("OpenSSL operation context unavailable");
    size_t size = op == ENCAPSULATE || op == DECAPSULATE ? kem(ctx, op, fields[1], out) :
                  signature(ctx, alg, op, fields, out);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(key);
    return size;
}

static uint64_t read64(FILE *file)
{
    uint64_t word = 0;
    for (int i = 0; i < 8; ++i) {
        int byte = fgetc(file);
        if (byte == EOF)
            fail("Truncated benchmark header");
        word = (word << 8) | (unsigned)byte;
    }
    return word;
}

static uint64_t timestamp(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        fail("Unable to read benchmark clock");
    return (uint64_t)ts.tv_sec * 1000000000 + (uint64_t)ts.tv_nsec;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--version") == 0) {
        puts(OpenSSL_version(OPENSSL_VERSION));
        return 0;
    }
    if (argc != 3)
        fail("Usage: openssl-bench INPUT OUTPUT");
    FILE *input = fopen(argv[1], "rb");
    if (!input)
        fail("Unable to open benchmark input");
    uint64_t repeats = read64(input);
    int algorithm = fgetc(input);
    int op = fgetc(input);
    if (!repeats || algorithm < 0 || algorithm > 2 || op < KEYGEN || op > VERIFY)
        fail("Invalid benchmark request");
    struct view fields[4];
    for (int i = 0; i < 4; ++i) {
        uint64_t length = read64(input);
        if (length > 16 * 1024 * 1024)
            fail("Oversize benchmark field");
        fields[i].length = (size_t)length;
        fields[i].data = malloc(fields[i].length ? fields[i].length : 1);
        if (!fields[i].data || fread(fields[i].data, 1, fields[i].length, input) != fields[i].length)
            fail("Truncated benchmark field or allocation failure");
    }
    if (fgetc(input) != EOF || fclose(input) != 0)
        fail("Invalid benchmark input");
    if (!OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL))
        fail("OpenSSL initialization failed");
    OSSL_PROVIDER *provider = OSSL_PROVIDER_load(NULL, "default");
    if (!provider)
        fail("OpenSSL default provider unavailable");

    unsigned char output[7856];
    size_t length = 0;
    uint64_t start = timestamp();
    for (uint64_t i = 0; i < repeats; ++i)
        length = run(&algorithms[algorithm], op, fields, output);
    uint64_t elapsed = timestamp() - start;

    FILE *result = fopen(argv[2], "wb");
    if (!result)
        fail("Unable to open benchmark output");
    for (int i = 7; i >= 0; --i) {
        if (fputc((int)((elapsed >> (8 * i)) & 255), result) == EOF)
            fail("Unable to write benchmark duration");
    }
    if (fwrite(output, 1, length, result) != length || fclose(result) != 0)
        fail("Unable to write benchmark result");
    OSSL_PROVIDER_unload(provider);
    for (int i = 0; i < 4; ++i)
        free(fields[i].data);
    return 0;
}
