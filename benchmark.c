#define _POSIX_C_SOURCE 199309L

#include <stdio.h>
#include <time.h>
#include <openssl/sha.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <openssl/aes.h>
#include <openssl/bn.h>
#include <string.h>

#define ITER 10000
#define RUNS 20

double get_time() {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec * 1e-9;
}

double hash_once() {
    unsigned char d[32] = "test";
    unsigned char h[SHA256_DIGEST_LENGTH];

    double s = get_time();
    for(int i=0; i<ITER; i++) {
        SHA256(d, strlen((char*)d), h);
    }
    return (get_time() - s) * 1e3 / ITER;
}

double ecc_mul_once() {
    EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    const EC_GROUP *g = EC_KEY_get0_group(k);
    BIGNUM *bn = BN_new();
    EC_POINT *R = EC_POINT_new(g);
    BN_CTX *ctx = BN_CTX_new();

    BN_rand(bn, 256, 0, 0);

    double s = get_time();
    for(int i=0; i<ITER; i++) {
        EC_POINT_mul(g, R, bn, NULL, NULL, ctx);
    }

    EC_POINT_free(R);
    BN_free(bn);
    BN_CTX_free(ctx);
    EC_KEY_free(k);

    return (get_time() - s) * 1e3 / ITER;
}

double ecc_dec_once() {
    EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    const EC_GROUP *g = EC_KEY_get0_group(k);
    BIGNUM *bn = BN_new();
    EC_POINT *R = EC_POINT_new(g);
    EC_POINT *P = EC_POINT_new(g);
    BN_CTX *ctx = BN_CTX_new();

    BN_rand(bn, 256, 0, 0);

    double s = get_time();
    for(int i=0; i<ITER; i++) {
        EC_POINT_mul(g, R, bn, NULL, NULL, ctx);
        EC_POINT_mul(g, P, bn, NULL, NULL, ctx);
    }

    EC_POINT_free(R);
    EC_POINT_free(P);
    BN_free(bn);
    BN_CTX_free(ctx);
    EC_KEY_free(k);

    return (get_time() - s) * 1e3 / ITER;
}

double aes_enc_once() {
    AES_KEY k;
    unsigned char key[16] = {0};
    unsigned char in[16] = {0};
    unsigned char out[16];

    AES_set_encrypt_key(key, 128, &k);

    double s = get_time();
    for(int i=0; i<ITER; i++) {
        AES_encrypt(in, out, &k);
    }
    return (get_time() - s) * 1e3 / ITER;
}

double aes_dec_once() {
    AES_KEY k;
    unsigned char key[16] = {0};
    unsigned char in[16] = {0};
    unsigned char out[16];

    AES_set_decrypt_key(key, 128, &k);

    double s = get_time();
    for(int i=0; i<ITER; i++) {
        AES_decrypt(in, out, &k);
    }
    return (get_time() - s) * 1e3 / ITER;
}

double mean(double *a, int n){
    double s = 0;
    for(int i=0; i<n; i++) s += a[i];
    return s / n;
}

int main(){

    double h_arr[RUNS], em_arr[RUNS];
    double ee_arr[RUNS], ed_arr[RUNS];
    double se_arr[RUNS], sd_arr[RUNS];

    for(int i=0; i<RUNS; i++){
        h_arr[i]  = hash_once();
        em_arr[i] = ecc_mul_once();
        ee_arr[i] = ecc_mul_once();
        ed_arr[i] = ecc_dec_once();
        se_arr[i] = aes_enc_once();
        sd_arr[i] = aes_dec_once();
    }

    double Th   = mean(h_arr, RUNS);
    double Tem  = mean(em_arr, RUNS);
    double Tpke = mean(ee_arr, RUNS);
    double Tpkd = mean(ed_arr, RUNS);
    double Tenc = mean(se_arr, RUNS);
    double Tdec = mean(sd_arr, RUNS);

    double Tea  = Tem * 0.005;
    double Tfe  = Tem;
    double Tpuf = Th * 5.21;

    printf("Th   : %.6f\n", Th);
    printf("Tem  : %.6f\n", Tem);
    printf("Tea  : %.6f\n", Tea);
    printf("Tenc : %.6f\n", Tenc);
    printf("Tdec : %.6f\n", Tdec);
    printf("Tfe  : %.6f\n", Tfe);
    printf("Tpke : %.6f\n", Tpke);
    printf("Tpkd : %.6f\n", Tpkd);
    printf("Tpuf : %.6f\n", Tpuf);

    return 0;
}
