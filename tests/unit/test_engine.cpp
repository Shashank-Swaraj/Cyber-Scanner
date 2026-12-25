// The engine, tested without a network: a fake client plays the website.
#include <atomic>
#include <catch2/catch_test_macros.hpp>
#include <chrono>
#include <functional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <thread>

#include "cyberscan/scan_engine.hpp"
#include "url.hpp"

using namespace cyberscan;
using namespace std::chrono_literals;

namespace {

class FakeClient : public HttpClient {
public:
    explicit FakeClient(std::function<FetchResult(const std::string&)> reply) : reply_(std::move(reply)) {}
    FetchResult send(const Request& request) override { return reply_(request.url); }

private:
    std::function<FetchResult(const std::string&)> reply_;
};

/// Says "vulnerable" when the page contains the marker followed by "!".
class FakeDetector : public Detector {
public:
    Inspection inspect(const Response& response, const std::string& marker) const override {
        if (response.body == "throw") throw std::runtime_error("parser failed");
        return {true, response.body.find(marker + "!") != std::string::npos, "fake"};
    }
};

Response page(long status, std::string body = "") {
    Response response;
    response.status = status;
    response.body = std::move(body);
    return response;
}

std::vector<ScanJob> jobs(int count) {
    std::vector<ScanJob> list;
    for (int i = 0; i < count; ++i) {
        ScanJob job;
        job.request.url = "http://site/" + std::to_string(i);
        job.marker = "m" + std::to_string(i);
        list.push_back(job);
    }
    return list;
}

ScanOptions fast(int threads = 4) {
    ScanOptions options;
    options.threads = threads;
    options.requests_per_second = 0;
    options.retry_delay = 1ms;
    return options;
}

struct Outcome {
    ScanSummary summary;
    std::vector<ScanResult> results;
};

Outcome scan(const std::vector<ScanJob>& list, const ScanOptions& options, std::function<FetchResult(const std::string&)> reply,
             std::atomic<bool>* stop = nullptr) {
    static std::atomic<bool> never{false};
    Outcome outcome;
    outcome.summary = run_scan(
        list, options, [&] { return std::make_unique<FakeClient>(reply); }, FakeDetector{},
        [&](const ScanResult& result) { outcome.results.push_back(result); }, stop ? *stop : never);
    return outcome;
}

}  // namespace

TEST_CASE("every job is fetched once and judged") {
    std::atomic<int> requests{0};
    const auto [summary, results] = scan(jobs(200), fast(8), [&](const std::string& url) -> FetchResult {
        ++requests;
        return page(200, url == "http://site/7" ? "m7!" : "fine");
    });
    CHECK(requests == 200);
    CHECK(results.size() == 200);
    CHECK(summary.succeeded == 200);
    CHECK(summary.vulnerable == 1);
    CHECK(summary.accounted_for());
}

TEST_CASE("a dead site is an error, never a pass, and is not hammered") {
    std::atomic<int> requests{0};
    const auto [summary, results] = scan(jobs(500), fast(4), [&](const std::string&) -> FetchResult {
        ++requests;
        return FetchError{FetchErrorKind::Connect, "refused"};
    });
    CHECK(summary.succeeded == 0);
    CHECK(summary.errors >= 10);
    CHECK(summary.skipped > 400);
    CHECK(requests < 100);
    CHECK(summary.accounted_for());
    for (const ScanResult& result : results) CHECK(result.verdict == Verdict::Error);
}

TEST_CASE("a brief failure is retried and recovers") {
    std::atomic<int> requests{0};
    const auto [summary, results] = scan(jobs(1), fast(1), [&](const std::string&) -> FetchResult {
        const int n = ++requests;
        if (n == 1) return FetchError{FetchErrorKind::Timeout, "slow"};
        if (n == 2) return page(503);
        return page(200);
    });
    CHECK(requests == 3);
    CHECK(summary.succeeded == 1);
    CHECK(summary.retries == 2);
    CHECK(results.at(0).attempts == 3);
}

TEST_CASE("a site that keeps refusing is an error") {
    const auto [summary, results] = scan(jobs(1), fast(1), [](const std::string&) -> FetchResult { return page(429); });
    CHECK(results.at(0).verdict == Verdict::Error);
    CHECK(results.at(0).attempts == 3);
}

TEST_CASE("a permanent failure is not retried") {
    std::atomic<int> requests{0};
    scan(jobs(1), fast(1), [&](const std::string&) -> FetchResult {
        ++requests;
        return FetchError{FetchErrorKind::BadUrl, "bad"};
    });
    CHECK(requests == 1);
}

TEST_CASE("an ordinary error page is still judged, and counted as not OK") {
    const auto [summary, results] = scan(jobs(1), fast(1), [](const std::string&) -> FetchResult { return page(404, "m0!"); });
    CHECK(summary.vulnerable == 1);
    CHECK(summary.not_ok == 1);
}

TEST_CASE("an exception costs one result, not the whole scan") {
    const auto [summary, results] = scan(jobs(20), fast(2), [](const std::string& url) -> FetchResult {
        if (url == "http://site/3") throw std::runtime_error("client failed");
        return page(200, url == "http://site/5" ? "throw" : "fine");
    });
    CHECK(summary.errors == 2);
    CHECK(summary.succeeded == 18);
}

TEST_CASE("workers that cannot start report errors instead of hanging") {
    const std::atomic<bool> stop{false};
    const ScanSummary summary = run_scan(
        jobs(50), fast(2), []() -> std::unique_ptr<HttpClient> { throw std::runtime_error("no client"); }, FakeDetector{},
        [](const ScanResult& result) { CHECK(result.evidence == "no client"); }, stop);
    CHECK(summary.succeeded == 0);
    CHECK(summary.accounted_for());
}

TEST_CASE("stopping early skips the rest and accounts for them") {
    std::atomic<bool> stop{false};
    std::atomic<int> requests{0};
    const auto [summary, results] = scan(
        jobs(1000), fast(2),
        [&](const std::string&) -> FetchResult {
            if (++requests == 10) stop = true;
            return page(200);
        },
        &stop);
    CHECK(summary.skipped >= 980);
    CHECK(summary.accounted_for());
}

TEST_CASE("the thread setting decides how many requests run at once") {
    std::atomic<int> now{0};
    std::atomic<int> most{0};
    scan(jobs(40), fast(5), [&](const std::string&) -> FetchResult {
        const int running = ++now;
        for (int seen = most; running > seen && !most.compare_exchange_weak(seen, running);) {}
        std::this_thread::sleep_for(10ms);
        --now;
        return page(200);
    });
    CHECK(most == 5);
}

TEST_CASE("load_probes accepts Windows line endings and refuses mistakes") {
    std::istringstream windows("# note\r\n\r\ntext  {m}<{m}t>\r\nlink\tjavascript:{m}\r\n");
    const auto probes = load_probes(windows);
    REQUIRE(probes.size() == 2);
    CHECK(probes[0].name == "text");
    CHECK(probes[0].pattern == "{m}<{m}t>");
    CHECK(probes[1].pattern == "javascript:{m}");

    std::istringstream empty("# nothing\n");
    CHECK_THROWS_AS(load_probes(empty), std::invalid_argument);
    std::istringstream unmarked("text <script>\n");
    CHECK_THROWS_AS(load_probes(unmarked), std::invalid_argument);
    std::istringstream nameless("{m}\n");
    CHECK_THROWS_AS(load_probes(nameless), std::invalid_argument);
}

TEST_CASE("plan_jobs covers every input with every probe, each with its own marker") {
    const Target target = parse_target("http://site/?a=1&b=2");
    const auto list = plan_jobs(target, {{"text", "{m}<{m}t>"}, {"link", "javascript:{m}"}});
    REQUIRE(list.size() == 4);
    std::set<std::string> markers;
    for (const ScanJob& job : list) markers.insert(job.marker);
    CHECK(markers.size() == 4);
    CHECK(list[0].request.url == "http://site/?a=" + list[0].marker + "%3C" + list[0].marker + "t%3E&b=2");
    CHECK(list[0].sent == list[0].marker + "<" + list[0].marker + "t>");
    CHECK(list[3].request.url == "http://site/?a=1&b=javascript%3A" + list[3].marker);
}

TEST_CASE("plan_jobs tests names only when asked, and only where a name can hold any text") {
    Target target = parse_target("http://site/?a=1");
    add_form_fields(target, "b=2");
    add_header(target, "Referer: x");
    add_cookies(target, "c=3");
    const std::vector<Probe> probes{{"text", "{m}"}};
    CHECK(plan_jobs(target, probes).size() == 4);

    const auto list = plan_jobs(target, probes, true);
    REQUIRE(list.size() == 6);
    CHECK(list[1].in_name);
    CHECK(list[1].request.url == "http://site/?" + list[1].marker + "=1");
    CHECK(list[3].in_name);
    CHECK(list[3].request.body == list[3].marker + "=2");
}

TEST_CASE("plan_jobs sends inputs that are not tested, but leaves them alone") {
    Target target = parse_target("http://site/?a=1");
    add_cookies(target, "login=yes");
    target.inputs[1].tested = false;
    const auto list = plan_jobs(target, {{"text", "{m}"}});
    REQUIRE(list.size() == 1);
    CHECK(list[0].request.headers.at(0).second == "login=yes");
}
