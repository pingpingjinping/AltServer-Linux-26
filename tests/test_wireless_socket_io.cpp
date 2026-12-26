#include "../AltServer_patched/WirelessSocketIO.hpp"

#include <cassert>
#include <chrono>
#include <cstring>
#include <iostream>
#include <signal.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

static void make_socket_pair(int fds[2])
{
    int rc = ::socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
    assert(rc == 0);
}

static void test_recv_immediate_eof_does_not_spin()
{
    int fds[2];
    make_socket_pair(fds);
    ::close(fds[1]); // Peer closes immediately without sending the 4-byte header.

    std::atomic<int> sock(fds[0]);
    std::vector<unsigned char> out;
    auto start = std::chrono::steady_clock::now();
    auto res = wireless_socket_recv_exact(sock, 4, out, 5000, 100);
    auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - start).count();

    assert(res.status == WirelessSocketIOStatus::Closed);
    assert(res.transferred == 0);
    assert(out.empty());
    assert(elapsedMs < 500);

    wireless_socket_close(sock);
    assert(sock.load() == -1);
}

static void test_recv_partial_then_eof()
{
    int fds[2];
    make_socket_pair(fds);

    const unsigned char partial[2] = { 0x10, 0x20 };
    assert(::send(fds[1], partial, sizeof(partial), 0) == 2);
    ::close(fds[1]);

    std::atomic<int> sock(fds[0]);
    std::vector<unsigned char> out;
    auto res = wireless_socket_recv_exact(sock, 4, out, 5000, 100);

    assert(res.status == WirelessSocketIOStatus::Closed);
    assert(res.transferred == 2);
    assert(out.size() == 2);
    assert(out[0] == 0x10 && out[1] == 0x20);

    wireless_socket_close(sock);
}

static void test_recv_chunked_success()
{
    int fds[2];
    make_socket_pair(fds);

    std::thread writer([peer = fds[1]]() {
        const unsigned char a[2] = { 0x04, 0x00 };
        const unsigned char b[2] = { 0x00, 0x00 };
        assert(::send(peer, a, sizeof(a), 0) == 2);
        std::this_thread::sleep_for(std::chrono::milliseconds(30));
        assert(::send(peer, b, sizeof(b), 0) == 2);
        ::close(peer);
    });

    std::atomic<int> sock(fds[0]);
    std::vector<unsigned char> out;
    auto res = wireless_socket_recv_exact(sock, 4, out, 2000, 50);

    writer.join();
    assert(res.status == WirelessSocketIOStatus::Ok);
    assert(res.transferred == 4);
    assert(out.size() == 4);
    assert(out[0] == 0x04 && out[1] == 0x00 && out[2] == 0x00 && out[3] == 0x00);

    wireless_socket_close(sock);
}

static void test_recv_silent_peer_times_out()
{
    int fds[2];
    make_socket_pair(fds);

    std::atomic<int> sock(fds[0]);
    std::vector<unsigned char> out;
    auto start = std::chrono::steady_clock::now();
    auto res = wireless_socket_recv_exact(sock, 4, out, 150, 50);
    auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - start).count();

    assert(res.status == WirelessSocketIOStatus::TimedOut);
    assert(res.errnum == ETIMEDOUT);
    assert(res.transferred == 0);
    assert(elapsedMs >= 130 && elapsedMs < 1000);

    wireless_socket_close(sock);
    ::close(fds[1]);
}

static void test_recv_invalid_fd_and_zero_size()
{
    std::atomic<int> closedSock(-1);
    std::vector<unsigned char> out;

    auto zeroRes = wireless_socket_recv_exact(closedSock, 0, out, 500, 50);
    assert(zeroRes.status == WirelessSocketIOStatus::Ok);
    assert(zeroRes.transferred == 0);

    auto closedRes = wireless_socket_recv_exact(closedSock, 4, out, 500, 50);
    assert(closedRes.status == WirelessSocketIOStatus::Closed);
    assert(closedRes.transferred == 0);
}

static void test_send_large_payload_and_closed_peer()
{
    // Verify multi-chunk send completes with exact byte offset progression.
    int fds[2];
    make_socket_pair(fds);

    std::vector<unsigned char> payload(256 * 1024);
    for (size_t i = 0; i < payload.size(); ++i)
    {
        payload[i] = static_cast<unsigned char>((i * 31) & 0xff);
    }

    std::vector<unsigned char> received;
    std::atomic<int> peerSock(fds[1]);
    std::thread reader([&]() {
        auto r = wireless_socket_recv_exact(peerSock, payload.size(), received, 5000, 50);
        assert(r.status == WirelessSocketIOStatus::Ok);
    });

    std::atomic<int> sock(fds[0]);
    auto sendRes = wireless_socket_send_all(sock, payload.data(), payload.size(), 5000, 50);
    reader.join();

    assert(sendRes.status == WirelessSocketIOStatus::Ok);
    assert(sendRes.transferred == payload.size());
    assert(received == payload);

    wireless_socket_close(sock);
    wireless_socket_close(peerSock);

    // Verify send to a closed peer fails cleanly without SIGPIPE or infinite loop.
    int fds2[2];
    make_socket_pair(fds2);
    ::close(fds2[1]);

    std::atomic<int> sock2(fds2[0]);
    const unsigned char msg[4] = { 1, 2, 3, 4 };
    auto failRes = wireless_socket_send_all(sock2, msg, sizeof(msg), 2000, 50);
    assert(failRes.status == WirelessSocketIOStatus::Closed || failRes.status == WirelessSocketIOStatus::Error);

    assert(wireless_socket_close(sock2) == fds2[0]);
    assert(wireless_socket_close(sock2) == -1); // Idempotent second close.
}

int main()
{
    test_recv_immediate_eof_does_not_spin();
    test_recv_partial_then_eof();
    test_recv_chunked_success();
    test_recv_silent_peer_times_out();
    test_recv_invalid_fd_and_zero_size();
    test_send_large_payload_and_closed_peer();

    std::cout << "All wireless socket I/O regression tests passed." << std::endl;
    return 0;
}
