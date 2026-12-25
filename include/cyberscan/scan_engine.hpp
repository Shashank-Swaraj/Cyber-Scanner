// Plans the requests, then runs them on a fixed number of worker threads.
#pragma once

#include <atomic>
#include <chrono>
#include <cstddef>
#include <functional>
#include <istream>
#include <vector>

#include "cyberscan/detector.hpp"
#include "cyberscan/http_client.hpp"
#include "cyberscan/types.hpp"

namespace cyberscan {

struct ScanOptions {
    int threads = 8;
    double requests_per_second = 5.0;  // shared by all threads; 0 means no limit
    int max_retries = 2;
    std::chrono::milliseconds retry_delay{200};  // doubles each time, plus a random part
    int max_consecutive_errors = 10;             // then the site is treated as down
};

struct ScanSummary {
    std::size_t planned = 0;
    std::size_t succeeded = 0;
    std::size_t errors = 0;
    std::size_t skipped = 0;  // never sent, because the scan was stopped early
    std::size_t retries = 0;
    std::size_t vulnerable = 0;
    std::size_t reflected = 0;
    std::size_t not_ok = 0;  // answered, but with a redirect or an error page
    std::chrono::milliseconds p50{0};
    std::chrono::milliseconds p95{0};
    std::chrono::milliseconds elapsed{0};

    /// Every planned request must end up somewhere. If not, the scanner itself has a bug.
    bool accounted_for() const { return succeeded + errors + skipped == planned; }
};

/// Reads "name pattern" lines. Skips blank lines and # comments, accepts Windows line endings.
/// Throws std::invalid_argument if a line is malformed or there are no probes at all.
std::vector<Probe> load_probes(std::istream& input);

/// One job for every tested input and probe. With `names`, the names of query and form fields are
/// tested as well as their values.
std::vector<ScanJob> plan_jobs(const Target& target, const std::vector<Probe>& probes, bool names = false);

/// Runs the jobs and waits for them. on_result is called once per finished job, never by two
/// threads at once. Setting `stop` ends the scan early; the jobs left are counted as skipped.
ScanSummary run_scan(const std::vector<ScanJob>& jobs, const ScanOptions& options, const ClientFactory& make_client,
                     const Detector& detector, const std::function<void(const ScanResult&)>& on_result,
                     const std::atomic<bool>& stop);

}  // namespace cyberscan
