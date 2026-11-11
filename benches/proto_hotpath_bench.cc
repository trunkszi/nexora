#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <nexora/http2/frame.hpp>
#include <nexora/http2/huffman.hpp>
#include <span>

namespace {

[[nodiscard]] std::int64_t NowNs() noexcept {
  timespec ts{};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<std::int64_t>(ts.tv_sec) * 1000000000LL + static_cast<std::int64_t>(ts.tv_nsec);
}

[[nodiscard]] constexpr std::uint64_t Percentile(std::span<const std::uint64_t> sorted, std::size_t num,
                                                 std::size_t den) noexcept {
  const std::size_t idx = ((sorted.size() - 1U) * num) / den;
  return sorted[idx];
}

}  // namespace

int main() {
  constexpr std::size_t samples = 1000;
  constexpr std::size_t batch_iters = 64;
  std::array<std::uint8_t, 64> raw{};
  for (std::size_t i = 0; i < raw.size(); ++i) raw[i] = static_cast<std::uint8_t>('a' + (i % 26));
  std::array<std::uint8_t, 256> encoded{};
  std::array<std::uint8_t, nexora::kHttp2FrameHeaderSize> header{};
  std::array<std::uint64_t, samples> samples_ns{};

  std::uint64_t checksum = 0;
  for (std::size_t w = 0; w < batch_iters; ++w) {
    auto size = nexora::HuffmanEncode(raw, encoded);
    if (!size) return 1;
    const nexora::Http2FrameHeader fields{static_cast<std::uint32_t>(w & 0xffffffU), nexora::Http2FrameType::kData, 0, 1};
    nexora::EncodeFrameHeader(fields, std::span<std::uint8_t, nexora::kHttp2FrameHeaderSize>{header});
    checksum += static_cast<std::uint64_t>(*size) + encoded[0] + header[0] + header[3];
  }

  for (std::size_t s = 0; s < samples; ++s) {
    const auto start = NowNs();
    for (std::size_t i = 0; i < batch_iters; ++i) {
      auto size = nexora::HuffmanEncode(raw, encoded);
      if (!size) return 1;
      const auto iter = s * batch_iters + i;
      const nexora::Http2FrameHeader fields{static_cast<std::uint32_t>(iter & 0xffffffU), nexora::Http2FrameType::kData, 0, 1};
      nexora::EncodeFrameHeader(fields, std::span<std::uint8_t, nexora::kHttp2FrameHeaderSize>{header});
      checksum += static_cast<std::uint64_t>(*size) + encoded[0] + header[0] + header[3];
    }
    const auto elapsed = NowNs() - start;
    samples_ns[s] = static_cast<std::uint64_t>(elapsed > 0 ? elapsed : 0);
  }
  asm volatile("" : "+r"(checksum) : : "memory");

  std::sort(samples_ns.begin(), samples_ns.end());
  const auto p50_ns = Percentile(samples_ns, 50, 100);
  const auto p90_ns = Percentile(samples_ns, 90, 100);
  const auto p99_ns = Percentile(samples_ns, 99, 100);
  const auto p999_ns = Percentile(samples_ns, 999, 1000);
  std::printf("proto_hotpath samples=%zu batch=%zu p50_ns=%llu p90_ns=%llu p99_ns=%llu p999_ns=%llu checksum=%llu\n", samples,
              batch_iters, static_cast<unsigned long long>(p50_ns), static_cast<unsigned long long>(p90_ns),
              static_cast<unsigned long long>(p99_ns), static_cast<unsigned long long>(p999_ns),
              static_cast<unsigned long long>(checksum));
  return checksum == 0 ? 1 : 0;
}
