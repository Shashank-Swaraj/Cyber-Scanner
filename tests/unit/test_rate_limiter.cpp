#include <atomic>
#include <catch2/catch_test_macros.hpp>
#include <chrono>
#include <thread>
#include <vector>

#include "rate_limiter.hpp"

using cyberscan::RateLimiter;
using Clock = std::chrono::steady_clock;

TEST_CASE("many threads together stay under the limit") {
    RateLimiter limiter(50);
    const auto start = Clock::now();
    {
        std::vector<std::jthread> threads;
        for (int t = 0; t < 5; ++t) threads.emplace_back([&] { for (int i = 0; i < 5; ++i) limiter.acquire([] { return false; }); });
    }
    // The first request is free; the other 24 must wait 20 ms each, 480 ms in all.
    CHECK(Clock::now() - start >= std::chrono::milliseconds(470));
}

TEST_CASE("0 means no limit") {
    RateLimiter limiter(0);
    const auto start = Clock::now();
    for (int i = 0; i < 10000; ++i) REQUIRE(limiter.acquire([] { return false; }));
    CHECK(Clock::now() - start < std::chrono::seconds(2));
}

TEST_CASE("a cancelled wait ends early") {
    RateLimiter limiter(0.01);  // one request every 100 seconds
    REQUIRE(limiter.acquire([] { return false; }));
    std::atomic<bool> cancelled{false};
    std::jthread canceller([&] { std::this_thread::sleep_for(std::chrono::milliseconds(50)); cancelled = true; });
    const auto start = Clock::now();
    CHECK_FALSE(limiter.acquire([&] { return cancelled.load(); }));
    CHECK(Clock::now() - start < std::chrono::seconds(2));
}
