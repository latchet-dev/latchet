/* Run from sdk-regressions.sh. A response to a closed descriptor must not
 * turn a partially copied request into an acknowledged one. */
#include "latchet.h"
#include <assert.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    latchet_options options = {.size = sizeof(options), .flags = LATCHET_FLAG_EPHEMERAL, .name = "ffisrv"};
    latchet_node server, client;
    latchet_listener listener;
    latchet_stream request;
    int sender, receiver;
    char *peer, *error = NULL;
    assert(latchet_up(&options, &server, NULL) == LATCHET_OK);
    assert(latchet_listen(server, 8743, 10000, &listener, NULL) == LATCHET_OK);
    options.name = "fficli";
    assert(latchet_up(&options, &client, NULL) == LATCHET_OK);
    assert(latchet_dial(client, "ffisrv", 8743, 10000, &request, &sender, NULL) == LATCHET_OK);
    assert(latchet_accept(listener, 10000, NULL, &receiver, &peer, NULL) == LATCHET_OK);
    latchet_string_free(peer);

    // Leave the receiver busy until flow control stalls the writer.
    struct timeval timeout = {.tv_usec = 300000};
    assert(setsockopt(sender, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0);
    char buf[65536] = {0};
    ssize_t n;
    long written = 0, received = 0;
    while ((n = write(sender, buf, sizeof(buf))) > 0) written += n;
    assert(errno == EAGAIN);
    assert(shutdown(sender, SHUT_WR) == 0);
    close(sender);
    assert(write(receiver, "ok", 2) == 2);
    shutdown(receiver, SHUT_WR);
    while ((n = read(receiver, buf, sizeof(buf))) > 0) received += n;
    assert(n == 0);
    int result = latchet_stream_wait_closed(request, 10000, &error);
    fprintf(stderr, "written=%ld received=%ld wait_closed=%d\n", written, received, result);
    assert(received == written || (result == LATCHET_ERROR && strstr(error, "io_error")));
    latchet_string_free(error);
    close(receiver);
    latchet_stream_free(request);
    latchet_listener_free(listener);
    latchet_node_free(client);
    latchet_node_free(server);
}
