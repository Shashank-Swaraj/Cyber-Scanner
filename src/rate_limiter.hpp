#pragma once

#include <chrono>
#include <functional>
#include <mutex>

namespace cyberscan {

/// A token bucket shared by all workers. Tokens refill at a steady rate and every request
/// spends one, so more threads never means more requests per second than allowed.
class RateLimiter {
public:
    /// 0 means no limit.
    explicit RateLimiter(double per_second);

    /// Waits for a token. Returns false if `cancelled` becomes true first.
    bool acquire(const std::function<bool()>& cancelled);

private:
    using Clock = std::chrono::steady_clock;  // unlike the wall clock, it never jumps

    const double per_second_;
    const double capacity_;
    std::mutex mutex_;
    double tokens_ = 1.0;
    Clock::time_point refilled_at_ = Clock::now();
};

}  // namespace cyberscan
