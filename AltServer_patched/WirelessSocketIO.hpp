#pragma once

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <errno.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

enum class WirelessSocketIOStatus
{
    Ok = 0,
    Closed,
    TimedOut,
    Error,
    InvalidArgument,
};

struct WirelessSocketIOResult
{
    WirelessSocketIOStatus status;
    int errnum;
    size_t transferred;
};

inline const char* wireless_socket_io_status_name(WirelessSocketIOStatus status)
{
    switch (status)
    {
    case WirelessSocketIOStatus::Ok:
        return "ok";
    case WirelessSocketIOStatus::Closed:
        return "closed";
    case WirelessSocketIOStatus::TimedOut:
        return "timed_out";
    case WirelessSocketIOStatus::Error:
        return "error";
    case WirelessSocketIOStatus::InvalidArgument:
        return "invalid_argument";
    }
    return "unknown";
}

inline int wireless_socket_close(std::atomic<int>& socketFd)
{
    int fd = socketFd.exchange(-1, std::memory_order_acq_rel);
    if (fd < 0)
    {
        return -1;
    }

    ::shutdown(fd, SHUT_RDWR);
    ::close(fd);
    return fd;
}

inline WirelessSocketIOResult wireless_socket_recv_exact(
    const std::atomic<int>& socketFd,
    size_t expectedBytes,
    std::vector<unsigned char>& out,
    int idleTimeoutMs = 60000,
    int pollSliceMs = 1000)
{
    out.clear();
    if (expectedBytes == 0)
    {
        return { WirelessSocketIOStatus::Ok, 0, 0 };
    }
    if (idleTimeoutMs <= 0 || pollSliceMs <= 0)
    {
        return { WirelessSocketIOStatus::InvalidArgument, EINVAL, 0 };
    }

    out.reserve(expectedBytes);
    unsigned char buffer[4096];
    auto lastProgress = std::chrono::steady_clock::now();

    while (out.size() < expectedBytes)
    {
        int fd = socketFd.load(std::memory_order_acquire);
        if (fd < 0)
        {
            return { WirelessSocketIOStatus::Closed, 0, out.size() };
        }

        auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - lastProgress).count();
        if (elapsedMs >= idleTimeoutMs)
        {
            return { WirelessSocketIOStatus::TimedOut, ETIMEDOUT, out.size() };
        }

        int remainingMs = static_cast<int>(idleTimeoutMs - elapsedMs);
        int waitMs = std::min(pollSliceMs, std::max(1, remainingMs));

        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;

        int pollResult = ::poll(&pfd, 1, waitMs);
        if (pollResult == 0)
        {
            continue;
        }
        if (pollResult < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            return { WirelessSocketIOStatus::Error, errno, out.size() };
        }

        if (pfd.revents & POLLNVAL)
        {
            return { WirelessSocketIOStatus::Closed, EBADF, out.size() };
        }
        if ((pfd.revents & (POLLERR | POLLHUP)) && !(pfd.revents & POLLIN))
        {
            return { WirelessSocketIOStatus::Closed, 0, out.size() };
        }

        size_t toRead = std::min(sizeof(buffer), expectedBytes - out.size());
        ssize_t readBytes = ::recv(fd, reinterpret_cast<char*>(buffer), toRead, 0);
        if (readBytes > 0)
        {
            out.insert(out.end(), buffer, buffer + readBytes);
            lastProgress = std::chrono::steady_clock::now();
        }
        else if (readBytes == 0)
        {
            // Peer closed the TCP stream cleanly (EOF).
            return { WirelessSocketIOStatus::Closed, 0, out.size() };
        }
        else
        {
            int err = errno;
            if (err == EINTR || err == EAGAIN || err == EWOULDBLOCK)
            {
                continue;
            }
            return { WirelessSocketIOStatus::Error, err, out.size() };
        }
    }

    return { WirelessSocketIOStatus::Ok, 0, out.size() };
}

inline WirelessSocketIOResult wireless_socket_send_all(
    const std::atomic<int>& socketFd,
    const unsigned char* data,
    size_t totalBytes,
    int idleTimeoutMs = 60000,
    int pollSliceMs = 1000)
{
    if (totalBytes == 0)
    {
        return { WirelessSocketIOStatus::Ok, 0, 0 };
    }
    if (data == nullptr || idleTimeoutMs <= 0 || pollSliceMs <= 0)
    {
        return { WirelessSocketIOStatus::InvalidArgument, EINVAL, 0 };
    }

    size_t totalSent = 0;
    auto lastProgress = std::chrono::steady_clock::now();

    while (totalSent < totalBytes)
    {
        int fd = socketFd.load(std::memory_order_acquire);
        if (fd < 0)
        {
            return { WirelessSocketIOStatus::Closed, 0, totalSent };
        }

        auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - lastProgress).count();
        if (elapsedMs >= idleTimeoutMs)
        {
            return { WirelessSocketIOStatus::TimedOut, ETIMEDOUT, totalSent };
        }

        int remainingMs = static_cast<int>(idleTimeoutMs - elapsedMs);
        int waitMs = std::min(pollSliceMs, std::max(1, remainingMs));

        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLOUT;
        pfd.revents = 0;

        int pollResult = ::poll(&pfd, 1, waitMs);
        if (pollResult == 0)
        {
            continue;
        }
        if (pollResult < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            return { WirelessSocketIOStatus::Error, errno, totalSent };
        }

        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))
        {
            return { WirelessSocketIOStatus::Closed, EPIPE, totalSent };
        }

        int sendFlags = 0;
#ifdef MSG_NOSIGNAL
        sendFlags = MSG_NOSIGNAL;
#endif
        ssize_t sentBytes = ::send(
            fd,
            reinterpret_cast<const char*>(data + totalSent),
            totalBytes - totalSent,
            sendFlags);
        if (sentBytes > 0)
        {
            totalSent += static_cast<size_t>(sentBytes);
            lastProgress = std::chrono::steady_clock::now();
        }
        else if (sentBytes == 0)
        {
            return { WirelessSocketIOStatus::Closed, 0, totalSent };
        }
        else
        {
            int err = errno;
            if (err == EINTR || err == EAGAIN || err == EWOULDBLOCK)
            {
                continue;
            }
            return { WirelessSocketIOStatus::Error, err, totalSent };
        }
    }

    return { WirelessSocketIOStatus::Ok, 0, totalSent };
}
