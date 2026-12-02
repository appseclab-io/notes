/* Lab 023: Mbed TLS as a TLS 1.3 server and client, default groups.
 *
 *   mbedtls-lab server PORT
 *   mbedtls-lab client PORT COUNT BIND
 *
 * One JSON line per connection on stdout. */
#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/pk.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <signal.h>

static double now(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return tv.tv_sec + tv.tv_usec / 1e6;
}

static void emit(const char *role, int port, int i, const char *src, double t0, int ret) {
    printf("{\"role\":\"%s\",\"stack\":\"mbedtls\",\"port\":%d,\"i\":%d,\"src\":\"%s\",\"t_start\":%.6f,\"t_end\":%.6f,\"ok\":%s,\"err\":%d}\n",
           role, port, i, src, t0, now(), ret == 0 ? "true" : "false", ret);
    fflush(stdout);
}

static int handshake(mbedtls_ssl_context *ssl) {
    int ret;
    while ((ret = mbedtls_ssl_handshake(ssl)) != 0)
        if (ret != MBEDTLS_ERR_SSL_WANT_READ && ret != MBEDTLS_ERR_SSL_WANT_WRITE) break;
    return ret;
}

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    signal(SIGPIPE, SIG_IGN); /* a peer that closes first must not kill the server */
    int port = atoi(argv[2]);
    char portstr[16];
    snprintf(portstr, sizeof portstr, "%d", port);
    psa_crypto_init();
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&drbg);
    mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy, (const unsigned char *)"lab023", 6);
    mbedtls_ssl_config conf;
    mbedtls_ssl_config_init(&conf);
    int server = strcmp(argv[1], "server") == 0;
    mbedtls_ssl_config_defaults(&conf, server ? MBEDTLS_SSL_IS_SERVER : MBEDTLS_SSL_IS_CLIENT,
                                MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
    mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &drbg);
    mbedtls_ssl_conf_min_tls_version(&conf, MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_conf_max_tls_version(&conf, MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_x509_crt crt;
    mbedtls_x509_crt_init(&crt);

    if (server) {
        mbedtls_pk_context key;
        mbedtls_pk_init(&key);
        if (mbedtls_x509_crt_parse_file(&crt, "/lab/pki/server.crt") ||
            mbedtls_pk_parse_keyfile(&key, "/lab/pki/server.key", NULL, mbedtls_ctr_drbg_random, &drbg) ||
            mbedtls_ssl_conf_own_cert(&conf, &crt, &key)) {
            fprintf(stderr, "cert/key\n");
            return 1;
        }
        mbedtls_net_context lfd, cfd;
        mbedtls_net_init(&lfd);
        if (mbedtls_net_bind(&lfd, "127.0.0.1", portstr, MBEDTLS_NET_PROTO_TCP)) { fprintf(stderr, "bind\n"); return 1; }
        fprintf(stderr, "ready %d\n", port);
        for (;;) {
            mbedtls_net_init(&cfd);
            if (mbedtls_net_accept(&lfd, &cfd, NULL, 0, NULL)) continue;
            double t0 = now();
            mbedtls_ssl_context ssl;
            mbedtls_ssl_init(&ssl);
            mbedtls_ssl_setup(&ssl, &conf);
            mbedtls_ssl_set_bio(&ssl, &cfd, mbedtls_net_send, NULL, mbedtls_net_recv_timeout);
            mbedtls_ssl_conf_read_timeout(&conf, 5000);
            int ret = handshake(&ssl);
            if (ret == 0) mbedtls_ssl_close_notify(&ssl);
            mbedtls_ssl_free(&ssl);
            mbedtls_net_free(&cfd);
            emit("server", port, -1, "127.0.0.1", t0, ret);
        }
    }

    int count = atoi(argv[3]);
    const char *src = argv[4];
    if (mbedtls_x509_crt_parse_file(&crt, "/lab/pki/ca.crt")) { fprintf(stderr, "ca\n"); return 1; }
    mbedtls_ssl_conf_ca_chain(&conf, &crt, NULL);
    mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_read_timeout(&conf, 5000);
    struct sockaddr_in to = {0}, me = {0};
    to.sin_family = me.sin_family = AF_INET;
    to.sin_port = htons(port);
    inet_pton(AF_INET, "127.0.0.1", &to.sin_addr);
    inet_pton(AF_INET, src, &me.sin_addr);
    for (int i = 0; i < count; i++) {
        double t0 = now();
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (bind(fd, (struct sockaddr *)&me, sizeof me) || connect(fd, (struct sockaddr *)&to, sizeof to)) {
            close(fd);
            emit("client", port, i, src, t0, -1);
            continue;
        }
        mbedtls_net_context nfd;
        mbedtls_net_init(&nfd);
        nfd.fd = fd;
        mbedtls_ssl_context ssl;
        mbedtls_ssl_init(&ssl);
        mbedtls_ssl_setup(&ssl, &conf);
        mbedtls_ssl_set_hostname(&ssl, "lab.test");
        mbedtls_ssl_set_bio(&ssl, &nfd, mbedtls_net_send, NULL, mbedtls_net_recv_timeout);
        int ret = handshake(&ssl);
        if (ret == 0) mbedtls_ssl_close_notify(&ssl);
        mbedtls_ssl_free(&ssl);
        mbedtls_net_free(&nfd);
        emit("client", port, i, src, t0, ret);
    }
    return 0;
}
