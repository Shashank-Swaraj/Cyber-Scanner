// How the scanner talks to a website. Tests replace this with a fake, so they need no network.
#pragma once

#include <chrono>
#include <cstddef>
#include <functional>
#include <memory>
#include <string>

#include "cyberscan/types.hpp"

namespace cyberscan {

class HttpClient {
public:
    virtual ~HttpClient() = default;
    virtual FetchResult send(const Request& request) = 0;
};

struct ClientOptions {
    std::chrono::milliseconds timeout{5000};
    std::size_t max_body_bytes = 2 * 1024 * 1024;
    bool check_certificates = true;
};

/// The real client, built on libcurl. One client must not be used by two threads at once.
std::unique_ptr<HttpClient> make_curl_client(const ClientOptions& options);

/// Called once per worker thread, so that each has a client of its own.
using ClientFactory = std::function<std::unique_ptr<HttpClient>()>;

}  // namespace cyberscan
