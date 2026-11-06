#include "net.h"

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <sstream>
#include <stdexcept>

#include "common.h"

namespace xtx {

namespace {

std::string ErrnoMessage(const std::string& prefix) {
  std::ostringstream oss;
  oss << prefix << ": " << std::strerror(errno);
  return oss.str();
}

std::uint64_t Htole64Portable(std::uint64_t x) {
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
  return x;
#else
  return __builtin_bswap64(x);
#endif
}

std::uint64_t LetoH64Portable(std::uint64_t x) {
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
  return x;
#else
  return __builtin_bswap64(x);
#endif
}

}  // namespace

Channel::Channel(int fd) : fd_(fd) {}

Channel::~Channel() {
  if (fd_ >= 0) {
    ::close(fd_);
  }
}

Channel::Channel(Channel&& other) noexcept : fd_(other.fd_) { other.fd_ = -1; }

Channel& Channel::operator=(Channel&& other) noexcept {
  if (this != &other) {
    if (fd_ >= 0) {
      ::close(fd_);
    }
    fd_ = other.fd_;
    other.fd_ = -1;
  }
  return *this;
}

Channel Channel::Connect(const std::string& host, std::uint16_t port) {
  struct addrinfo hints;
  std::memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;

  struct addrinfo* result = nullptr;
  const std::string port_str = std::to_string(port);
  int rc = ::getaddrinfo(host.c_str(), port_str.c_str(), &hints, &result);
  Check(rc == 0, "getaddrinfo failed for host '" + host + "': " + gai_strerror(rc));

  // Retry connect for up to ~30s so the connecting party tolerates the
  // listener still spinning up after the dealer phase.
  int sock = -1;
  const int max_attempts = 60;
  const useconds_t backoff_us = 500 * 1000;  // 0.5s
  for (int attempt = 0; attempt < max_attempts && sock < 0; ++attempt) {
    for (struct addrinfo* rp = result; rp != nullptr; rp = rp->ai_next) {
      sock = ::socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
      if (sock < 0) {
        continue;
      }
      if (::connect(sock, rp->ai_addr, rp->ai_addrlen) == 0) {
        break;
      }
      ::close(sock);
      sock = -1;
    }
    if (sock < 0 && attempt + 1 < max_attempts) {
      ::usleep(backoff_us);
    }
  }
  ::freeaddrinfo(result);

  Check(sock >= 0, "failed to connect to " + host + ":" + port_str);
  return Channel(sock);
}

Channel Channel::ListenAndAccept(std::uint16_t port) {
  const int listener = ::socket(AF_INET, SOCK_STREAM, 0);
  Check(listener >= 0, ErrnoMessage("socket creation failed"));

  int opt = 1;
  Check(::setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) == 0,
        ErrnoMessage("setsockopt(SO_REUSEADDR) failed"));

  sockaddr_in addr;
  std::memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_ANY);
  addr.sin_port = htons(port);

  Check(::bind(listener, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0,
        ErrnoMessage("bind failed"));
  Check(::listen(listener, 1) == 0, ErrnoMessage("listen failed"));

  const int accepted = ::accept(listener, nullptr, nullptr);
  const int saved_errno = errno;
  ::close(listener);
  errno = saved_errno;
  Check(accepted >= 0, ErrnoMessage("accept failed"));
  return Channel(accepted);
}

void Channel::SendAll(const void* data, std::size_t bytes) {
  const char* ptr = reinterpret_cast<const char*>(data);
  std::size_t sent = 0;
  while (sent < bytes) {
    const ssize_t rc = ::send(fd_, ptr + sent, bytes - sent, 0);
    Check(rc >= 0, ErrnoMessage("send failed"));
    sent += static_cast<std::size_t>(rc);
  }
}

void Channel::RecvAll(void* data, std::size_t bytes) {
  char* ptr = reinterpret_cast<char*>(data);
  std::size_t received = 0;
  while (received < bytes) {
    const ssize_t rc = ::recv(fd_, ptr + received, bytes - received, MSG_WAITALL);
    Check(rc > 0, rc == 0 ? "peer closed connection unexpectedly"
                           : ErrnoMessage("recv failed"));
    received += static_cast<std::size_t>(rc);
  }
}

void Channel::SendU64(std::uint64_t value) {
  value = Htole64Portable(value);
  SendAll(&value, sizeof(value));
}

std::uint64_t Channel::RecvU64() {
  std::uint64_t value = 0;
  RecvAll(&value, sizeof(value));
  return LetoH64Portable(value);
}

void Channel::ExchangeU64Vector(const std::vector<std::uint64_t>& local,
                                std::vector<std::uint64_t>* remote,
                                int party_id) {
  Check(remote != nullptr, "null remote vector passed to ExchangeU64Vector");

  if (party_id == 0) {
    SendU64(local.size());
    if (!local.empty()) {
      SendAll(local.data(), local.size() * sizeof(std::uint64_t));
    }
    const std::uint64_t count = RecvU64();
    remote->resize(count);
    if (count != 0) {
      RecvAll(remote->data(), count * sizeof(std::uint64_t));
    }
  } else {
    const std::uint64_t count = RecvU64();
    remote->resize(count);
    if (count != 0) {
      RecvAll(remote->data(), count * sizeof(std::uint64_t));
    }
    SendU64(local.size());
    if (!local.empty()) {
      SendAll(local.data(), local.size() * sizeof(std::uint64_t));
    }
  }
}

}  // namespace xtx
