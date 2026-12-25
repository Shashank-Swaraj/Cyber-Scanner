#include <atomic>
#include <catch2/catch_test_macros.hpp>
#include <chrono>
#include <thread>
#include <vector>

#include "cyberscan/bounded_queue.hpp"

using cyberscan::BoundedQueue;

TEST_CASE("items come out in order, and closing still serves what is left") {
    BoundedQueue<int> queue(4);
    CHECK(queue.push(1));
    CHECK(queue.push(2));
    queue.close();
    CHECK_FALSE(queue.push(3));
    CHECK(queue.pop() == 1);
    CHECK(queue.pop() == 2);
    CHECK(queue.pop() == std::nullopt);
}

TEST_CASE("close wakes every waiting thread") {
    BoundedQueue<int> queue(1);
    std::atomic<int> finished{0};
    {
        std::vector<std::jthread> waiting;
        for (int i = 0; i < 8; ++i) waiting.emplace_back([&] { if (!queue.pop()) ++finished; });
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        queue.close();
    }
    CHECK(finished == 8);
}

TEST_CASE("a full queue makes the producer wait") {
    BoundedQueue<int> queue(1);
    REQUIRE(queue.push(1));
    std::atomic<bool> pushed{false};
    std::jthread producer([&] { queue.push(2); pushed = true; });
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    CHECK_FALSE(pushed);
    CHECK(queue.pop() == 1);
    CHECK(queue.pop() == 2);
}

TEST_CASE("nothing is lost or repeated with many threads") {
    static constexpr int PRODUCERS = 4;
    static constexpr int EACH = 5000;
    BoundedQueue<int> queue(8);
    std::vector<std::atomic<int>> seen(PRODUCERS * EACH);
    {
        std::vector<std::jthread> consumers;
        for (int i = 0; i < 4; ++i) {
            consumers.emplace_back([&] { while (auto item = queue.pop()) ++seen[static_cast<std::size_t>(*item)]; });
        }
        {
            std::vector<std::jthread> producers;
            for (int p = 0; p < PRODUCERS; ++p) producers.emplace_back([&, p] { for (int i = 0; i < EACH; ++i) queue.push(p * EACH + i); });
        }
        queue.close();
    }
    int wrong = 0;
    for (const auto& count : seen) wrong += count != 1;
    CHECK(wrong == 0);
}
