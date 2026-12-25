#include "rate_limiter.hpp"

#include <algorithm>
#include <thread>

namespace cyberscan {

using Seconds = std::chrono::duration<double>;

// At most a tenth of a second's worth of requests may go out together.
RateLimiter::RateLimiter(double per_second) : per_second_(per_second), capacity_(std::max(1.0, per_second / 10)) {}

bool RateLimiter::acquire(const std::function<bool()>& cancelled) {
    static constexpr Seconds LONGEST_NAP{0.05};  // so that Ctrl+C is noticed quickly

    while (!cancelled()) {
        if (per_second_ <= 0) return true;
        Seconds wait{0};
        {
            std::lock_guard lock(mutex_);
            const auto now = Clock::now();
            tokens_ = std::min(capacity_, tokens_ + Seconds(now - refilled_at_).count() * per_second_);
            refilled_at_ = now;
            if (tokens_ >= 1.0) {
                tokens_ -= 1.0;
                return true;
            }
            wait = Seconds((1.0 - tokens_) / per_second_);
        }  // the lock is released before sleeping, or every other worker would sleep too
        std::this_thread::sleep_for(std::min(wait, LONGEST_NAP));
    }
    return false;
}

}  // namespace cyberscan
