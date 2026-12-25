#include "cyberscan/scan_engine.hpp"

#include <algorithm>
#include <cmath>
#include <exception>
#include <mutex>
#include <optional>
#include <random>
#include <stdexcept>
#include <string>
#include <thread>

#include "cyberscan/bounded_queue.hpp"
#include "rate_limiter.hpp"
#include "url.hpp"

namespace cyberscan {
namespace {

using std::chrono::milliseconds;

/// Lower-case letters and digits only: it must survive any filter and work as a tag name.
std::string random_marker(std::mt19937_64& random) {
    static constexpr char LETTERS[] = "abcdefghijklmnopqrstuvwxyz0123456789";
    std::uniform_int_distribution<std::size_t> pick(0, sizeof(LETTERS) - 2);
    std::string marker = "zq";
    for (int i = 0; i < 8; ++i) marker += LETTERS[pick(random)];
    return marker;
}

std::string fill(std::string pattern, const std::string& marker) {
    for (std::size_t at = pattern.find("{m}"); at != std::string::npos; at = pattern.find("{m}", at + marker.size())) {
        pattern.replace(at, 3, marker);
    }
    return pattern;
}

/// Worth another try: the same request may work a moment later.
bool is_temporary(const FetchResult& fetched) {
    if (const auto* error = std::get_if<FetchError>(&fetched)) {
        return error->kind == FetchErrorKind::Timeout || error->kind == FetchErrorKind::Connect;
    }
    const long status = std::get<Response>(fetched).status;
    return status == 429 || status == 503;
}

/// The value that `share` of the sorted list does not exceed (nearest rank).
milliseconds percentile(const std::vector<milliseconds>& sorted, double share) {
    if (sorted.empty()) return milliseconds{0};
    const auto rank = static_cast<std::size_t>(std::ceil(share * static_cast<double>(sorted.size())));
    return sorted[std::max<std::size_t>(rank, 1) - 1];
}

class Scan {
public:
    Scan(const ScanOptions& options, const ClientFactory& make_client, const Detector& detector,
         const std::function<void(const ScanResult&)>& on_result, const std::atomic<bool>& stop)
        : options_(options),
          make_client_(make_client),
          detector_(detector),
          on_result_(on_result),
          stop_(stop),
          limiter_(options.requests_per_second),
          queue_(static_cast<std::size_t>(options.threads) * 2) {}

    ScanSummary run(const std::vector<ScanJob>& jobs) {
        const auto started = std::chrono::steady_clock::now();
        summary_.planned = jobs.size();
        {
            std::vector<std::jthread> workers;
            // Destroyed before `workers`, so the queue is always closed before the threads are
            // joined, even if starting one of them throws. Otherwise they would wait forever.
            const QueueCloser closer{queue_};
            for (int i = 0; i < options_.threads; ++i) workers.emplace_back([this] { work(); });
            for (const ScanJob& job : jobs) queue_.push(job);
        }
        std::sort(latencies_.begin(), latencies_.end());
        summary_.p50 = percentile(latencies_, 0.50);
        summary_.p95 = percentile(latencies_, 0.95);
        summary_.elapsed = std::chrono::duration_cast<milliseconds>(std::chrono::steady_clock::now() - started);
        return summary_;
    }

private:
    struct QueueCloser {
        BoundedQueue<ScanJob>& queue;
        ~QueueCloser() { queue.close(); }
    };

    bool stopping() const { return stop_ || site_is_down_; }

    /// One worker: takes jobs until the queue is closed and used up. After a stop it keeps
    /// taking them, only to count them, so that every planned request is accounted for.
    void work() {
        std::unique_ptr<HttpClient> client;
        std::string start_error;
        try {
            client = make_client_();
        } catch (const std::exception& error) {
            start_error = error.what();
        }
        std::mt19937 random(std::random_device{}());

        while (const std::optional<ScanJob> job = queue_.pop()) {
            std::optional<ScanResult> result;
            if (!stopping()) {
                result = client ? process(*client, *job, random) : failed(*job, start_error);
            }
            record(result);
        }
    }

    static ScanResult failed(const ScanJob& job, const std::string& reason) {
        ScanResult result;
        result.job = job;
        result.evidence = reason;
        return result;
    }

    /// Fetches and judges one page. Returns nothing if the scan was stopped before it was sent.
    std::optional<ScanResult> process(HttpClient& client, const ScanJob& job, std::mt19937& random) {
        ScanResult result = failed(job, "");
        try {
            FetchResult fetched;
            for (int attempt = 0;; ++attempt) {
                if (!limiter_.acquire([this] { return stopping(); })) {
                    if (attempt == 0) return std::nullopt;
                    break;
                }
                fetched = client.send(job.request);
                result.attempts = attempt + 1;
                if (!is_temporary(fetched) || attempt >= options_.max_retries) break;
                wait_before_retry(attempt, random);
            }

            if (const auto* error = std::get_if<FetchError>(&fetched)) {
                result.evidence = error->detail;
                return result;
            }
            const auto& response = std::get<Response>(fetched);
            result.status = response.status;
            result.latency = response.latency;
            if (is_temporary(fetched)) {
                result.evidence = "the site kept refusing (HTTP " + std::to_string(response.status) + ")";
                return result;
            }
            const Inspection inspection = detector_.inspect(response, job.marker);
            result.verdict = inspection.vulnerable ? Verdict::Vulnerable : Verdict::NoFinding;
            result.reflected = inspection.reflected;
            result.evidence = inspection.evidence;
        } catch (const std::exception& error) {
            result.verdict = Verdict::Error;
            result.evidence = error.what();
        }
        return result;
    }

    /// Waits longer each time. The random part stops all workers from retrying at the same moment.
    void wait_before_retry(int attempt, std::mt19937& random) const {
        const auto delay = options_.retry_delay * (1 << std::min(attempt, 10));
        std::uniform_int_distribution<milliseconds::rep> extra(0, delay.count());
        const auto until = std::chrono::steady_clock::now() + delay + milliseconds(extra(random));
        while (!stopping() && std::chrono::steady_clock::now() < until) {
            std::this_thread::sleep_for(std::min<milliseconds>(delay, milliseconds{20}));
        }
    }

    void record(const std::optional<ScanResult>& result) {
        std::lock_guard lock(mutex_);
        if (!result) {
            ++summary_.skipped;
            return;
        }
        if (result->attempts > 1) summary_.retries += static_cast<std::size_t>(result->attempts - 1);
        if (result->verdict == Verdict::Error) {
            ++summary_.errors;
            if (++consecutive_errors_ >= options_.max_consecutive_errors) site_is_down_ = true;
        } else {
            ++summary_.succeeded;
            consecutive_errors_ = 0;
            latencies_.push_back(result->latency);
            if (result->verdict == Verdict::Vulnerable) ++summary_.vulnerable;
            if (result->reflected) ++summary_.reflected;
            if (result->status < 200 || result->status > 299) ++summary_.not_ok;
        }
        on_result_(*result);
    }

    const ScanOptions& options_;
    const ClientFactory& make_client_;
    const Detector& detector_;
    const std::function<void(const ScanResult&)>& on_result_;
    const std::atomic<bool>& stop_;

    RateLimiter limiter_;
    BoundedQueue<ScanJob> queue_;
    std::atomic<bool> site_is_down_{false};

    std::mutex mutex_;  // guards everything below, and calls to on_result_
    ScanSummary summary_;
    std::vector<milliseconds> latencies_;
    int consecutive_errors_ = 0;
};

}  // namespace

std::vector<Probe> load_probes(std::istream& input) {
    std::vector<Probe> probes;
    std::string line;
    while (std::getline(input, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();  // Windows line ending
        if (line.empty() || line.front() == '#') continue;
        const std::size_t name_end = line.find_first_of(" \t");
        const std::size_t start = name_end == std::string::npos ? name_end : line.find_first_not_of(" \t", name_end);
        if (start == std::string::npos || line.find("{m}", start) == std::string::npos) {
            throw std::invalid_argument("each probe needs a name and a pattern containing {m}: " + line);
        }
        probes.push_back({line.substr(0, name_end), line.substr(start)});
    }
    if (probes.empty()) throw std::invalid_argument("the probe file has no probes in it");
    return probes;
}

std::vector<ScanJob> plan_jobs(const Target& target, const std::vector<Probe>& probes, bool names) {
    std::mt19937_64 random(std::random_device{}());
    std::vector<ScanJob> jobs;
    const auto add = [&](std::size_t i, bool in_name) {
        const Input& input = target.inputs[i];
        for (const Probe& probe : probes) {
            const std::string marker = random_marker(random);
            const std::string sent = fill(probe.pattern, marker);
            jobs.push_back({build_request(target, i, sent, in_name), input.place, input.name, probe.name, marker, sent, in_name});
        }
    };
    for (std::size_t i = 0; i < target.inputs.size(); ++i) {
        const Input& input = target.inputs[i];
        if (!input.tested) continue;
        add(i, false);
        if (names && (input.place == Place::Query || input.place == Place::Form)) add(i, true);
    }
    return jobs;
}

ScanSummary run_scan(const std::vector<ScanJob>& jobs, const ScanOptions& options, const ClientFactory& make_client,
                     const Detector& detector, const std::function<void(const ScanResult&)>& on_result,
                     const std::atomic<bool>& stop) {
    if (options.threads < 1) throw std::invalid_argument("at least one thread is needed");
    return Scan(options, make_client, detector, on_result, stop).run(jobs);
}

}  // namespace cyberscan
