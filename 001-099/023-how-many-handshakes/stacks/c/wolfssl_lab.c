/* Lab 023: wolfSSL as a TLS 1.3 server and client, default groups.
 *
 *   wolfssl-lab server PORT
 *   wolfssl-lab client PORT COUNT BIND
 *
 * One JSON line per connection on stdout. */
#include <wolfssl/options.h>
#include <wolfssl/ssl.h>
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

static void emit(const char *role, int port, int i, const char *src, double t0, int ok, int err) {
    printf("{\"role\":\"%s\",\"stack\":\"wolfssl\",\"port\":%d,\"i\":%d,\"src\":\"%s\",\"t_start\":%.6f,\"t_end\":%.6f,\"ok\":%s,\"err\":%d}\n",
           role, port, i, src, t0, now(), ok ? "true" : "false", err);
    fflush(stdout);
}

static void timeouts(int fd) {
    struct timeval tv = {5, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
}

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    signal(SIGPIPE, SIG_IGN); /* a peer that closes first must not kill the server */
    int port = atoi(argv[2]);
    wolfSSL_Init();
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);

    if (strcmp(argv[1], "server") == 0) {
        WOLFSSL_CTX *ctx = wolfSSL_CTX_new(wolfTLSv1_3_server_method());
        if (wolfSSL_CTX_use_certificate_file(ctx, "/lab/pki/server.crt", WOLFSSL_FILETYPE_PEM) != WOLFSSL_SUCCESS ||
            wolfSSL_CTX_use_PrivateKey_file(ctx, "/lab/pki/server.key", WOLFSSL_FILETYPE_PEM) != WOLFSSL_SUCCESS) {
            fprintf(stderr, "cert/key\n");
            return 1;
        }
        int ls = socket(AF_INET, SOCK_STREAM, 0), one = 1;
        setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        if (bind(ls, (struct sockaddr *)&addr, sizeof addr) || listen(ls, 64)) { perror("listen"); return 1; }
        fprintf(stderr, "ready %d\n", port);
        for (;;) {
            int fd = accept(ls, NULL, NULL);
            if (fd < 0) continue;
            double t0 = now();
            timeouts(fd);
            WOLFSSL *ssl = wolfSSL_new(ctx);
            wolfSSL_set_fd(ssl, fd);
            int ret = wolfSSL_accept(ssl);
            int err = ret == WOLFSSL_SUCCESS ? 0 : wolfSSL_get_error(ssl, ret);
            if (ret == WOLFSSL_SUCCESS) wolfSSL_shutdown(ssl);
            wolfSSL_free(ssl);
            close(fd);
            emit("server", port, -1, "127.0.0.1", t0, ret == WOLFSSL_SUCCESS, err);
        }
    }

    int count = atoi(argv[3]);
    const char *src = argv[4];
    WOLFSSL_CTX *ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
    if (wolfSSL_CTX_load_verify_locations(ctx, "/lab/pki/ca.crt", NULL) != WOLFSSL_SUCCESS) { fprintf(stderr, "ca\n"); return 1; }
    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER, NULL);
    for (int i = 0; i < count; i++) {
        double t0 = now();
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in me = {0};
        me.sin_family = AF_INET;
        inet_pton(AF_INET, src, &me.sin_addr);
        timeouts(fd);
        if (bind(fd, (struct sockaddr *)&me, sizeof me) || connect(fd, (struct sockaddr *)&addr, sizeof addr)) {
            close(fd);
            emit("client", port, i, src, t0, 0, -1);
            continue;
        }
        WOLFSSL *ssl = wolfSSL_new(ctx);
        wolfSSL_set_fd(ssl, fd);
        wolfSSL_UseSNI(ssl, WOLFSSL_SNI_HOST_NAME, "lab.test", 8);
        wolfSSL_check_domain_name(ssl, "lab.test");
        int ret = wolfSSL_connect(ssl);
        int err = ret == WOLFSSL_SUCCESS ? 0 : wolfSSL_get_error(ssl, ret);
        if (ret == WOLFSSL_SUCCESS) wolfSSL_shutdown(ssl);
        wolfSSL_free(ssl);
        close(fd);
        emit("client", port, i, src, t0, ret == WOLFSSL_SUCCESS, err);
    }
    return 0;
}
