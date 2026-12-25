#include <curl/curl.h>

#include <memory>
#include <mutex>
#include <new>
#include <stdexcept>
#include <string>
#include <utility>

#include "cyberscan/http_client.hpp"

namespace cyberscan {
namespace {

struct CurlDeleter {
    void operator()(CURL* handle) const { curl_easy_cleanup(handle); }
};

struct ListDeleter {
    void operator()(curl_slist* list) const { curl_slist_free_all(list); }
};
using HeaderList = std::unique_ptr<curl_slist, ListDeleter>;

HeaderList header_list(const Request& request) {
    HeaderList list;
    for (const auto& [name, value] : request.headers) {
        // "Name:" with nothing after it would tell libcurl to leave the header out.
        const std::string line = value.empty() ? name + ';' : name + ": " + value;
        curl_slist* longer = curl_slist_append(list.get(), line.c_str());
        if (!longer) throw std::bad_alloc();
        static_cast<void>(list.release());  // it is part of the longer list now
        list.reset(longer);
    }
    return list;
}

struct Sink {
    std::string body;
    std::size_t limit;
    bool overflowed = false;
};

/// libcurl calls this for every chunk that arrives. Returning less than it was given ends the
/// download, which is how the size limit works. Exceptions must not pass through C code.
std::size_t receive(char* data, std::size_t size, std::size_t count, void* user) noexcept {
    auto& sink = *static_cast<Sink*>(user);
    const std::size_t bytes = size * count;
    if (bytes > sink.limit - sink.body.size()) {
        sink.overflowed = true;
        return 0;
    }
    try {
        sink.body.append(data, bytes);
    } catch (const std::bad_alloc&) {
        return 0;
    }
    return bytes;
}

FetchErrorKind kind_of(CURLcode code) {
    switch (code) {
        case CURLE_URL_MALFORMAT:
        case CURLE_UNSUPPORTED_PROTOCOL:
            return FetchErrorKind::BadUrl;
        case CURLE_OPERATION_TIMEDOUT:
            return FetchErrorKind::Timeout;
        case CURLE_COULDNT_RESOLVE_HOST:
        case CURLE_COULDNT_CONNECT:
        case CURLE_GOT_NOTHING:
        case CURLE_SEND_ERROR:
        case CURLE_RECV_ERROR:
            return FetchErrorKind::Connect;
        default:
            return FetchErrorKind::Other;
    }
}

class CurlClient final : public HttpClient {
public:
    explicit CurlClient(const ClientOptions& options) : options_(options), handle_(curl_easy_init()) {
        if (!handle_) throw std::runtime_error("could not start libcurl");
    }

    FetchResult send(const Request& request) override {
        CURL* curl = handle_.get();
        const HeaderList headers = header_list(request);  // libcurl reads it while the request runs
        Sink sink{{}, options_.max_body_bytes};

        curl_easy_reset(curl);  // clears the settings but keeps the connection open for reuse
        curl_easy_setopt(curl, CURLOPT_URL, request.url.c_str());
        curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "http,https");
        curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);  // a redirect could leave the allowed host
        curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, static_cast<long>(options_.timeout.count()));
        curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);  // signals and threads do not mix
        curl_easy_setopt(curl, CURLOPT_ACCEPT_ENCODING, "");
        curl_easy_setopt(curl, CURLOPT_USERAGENT, "cyberscan/1.0");
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers.get());
        if (request.post) {
            curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(request.body.size()));
            curl_easy_setopt(curl, CURLOPT_POSTFIELDS, request.body.c_str());
        }
        if (!options_.check_certificates) {
            curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
            curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);
        }
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, &receive);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &sink);

        const CURLcode code = curl_easy_perform(curl);
        if (sink.overflowed) return FetchError{FetchErrorKind::TooLarge, "page is larger than the size limit"};
        if (code != CURLE_OK) return FetchError{kind_of(code), curl_easy_strerror(code)};

        Response response;
        const char* content_type = nullptr;
        curl_off_t microseconds = 0;
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &response.status);
        curl_easy_getinfo(curl, CURLINFO_CONTENT_TYPE, &content_type);
        curl_easy_getinfo(curl, CURLINFO_TOTAL_TIME_T, &microseconds);
        if (content_type) response.content_type = content_type;
        response.latency = std::chrono::milliseconds(microseconds / 1000);
        response.body = std::move(sink.body);
        return response;
    }

private:
    ClientOptions options_;
    std::unique_ptr<CURL, CurlDeleter> handle_;
};

}  // namespace

std::unique_ptr<HttpClient> make_curl_client(const ClientOptions& options) {
    static std::once_flag started;  // global set-up must happen once, before any thread uses libcurl
    std::call_once(started, [] { curl_global_init(CURL_GLOBAL_DEFAULT); });
    return std::make_unique<CurlClient>(options);
}

}  // namespace cyberscan
