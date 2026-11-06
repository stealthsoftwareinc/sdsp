#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace xtx {

class Channel {
 public:
  Channel() = default;
  explicit Channel(int fd);
  ~Channel();

  Channel(const Channel&) = delete;
  Channel& operator=(const Channel&) = delete;
  Channel(Channel&& other) noexcept;
  Channel& operator=(Channel&& other) noexcept;

  static Channel Connect(const std::string& host, std::uint16_t port);
  static Channel ListenAndAccept(std::uint16_t port);

  void SendAll(const void* data, std::size_t bytes);
  void RecvAll(void* data, std::size_t bytes);

  void SendU64(std::uint64_t value);
  std::uint64_t RecvU64();

  void ExchangeU64Vector(const std::vector<std::uint64_t>& local,
                         std::vector<std::uint64_t>* remote, int party_id);

 private:
  int fd_ = -1;
};

}  // namespace xtx
