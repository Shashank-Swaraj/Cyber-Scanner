#include "url.hpp"

#include <curl/curl.h>

#include <algorithm>
#include <memory>
#include <stdexcept>

namespace cyberscan {
namespace {

struct UrlDeleter {
    void operator()(CURLU* url) const { curl_url_cleanup(url); }
};

/// One part of the URL, or an empty string if it has none.
std::string part(CURLU* url, CURLUPart which) {
    char* text = nullptr;
    if (curl_url_get(url, which, &text, 0) != CURLUE_OK) return "";
    std::string copy(text);
    curl_free(text);
    return copy;
}

std::string_view trim(std::string_view text) {
    while (!text.empty() && text.front() == ' ') text.remove_prefix(1);
    while (!text.empty() && text.back() == ' ') text.remove_suffix(1);
    return text;
}

/// A line break inside a header would let its text add headers of its own.
void refuse_control_characters(std::string_view text) {
    const auto is_control = [](char c) { return static_cast<unsigned char>(c) < 0x20 || c == 0x7F; };
    if (std::any_of(text.begin(), text.end(), is_control)) {
        throw std::invalid_argument("headers and cookies cannot contain line breaks or other control characters");
    }
}

/// Splits "a=1&b=2" (or cookies, with ';') into inputs. A name alone counts as an empty value.
void add_pairs(Target& target, Place place, std::string_view text, char separator) {
    for (std::size_t start = 0; start < text.size();) {
        const std::size_t end = std::min(text.find(separator, start), text.size());
        const std::string_view pair = trim(text.substr(start, end - start));
        const std::size_t equals = std::min(pair.find('='), pair.size());
        const std::string_view value = equals < pair.size() ? pair.substr(equals + 1) : std::string_view();
        if (equals > 0) target.inputs.push_back({place, std::string(pair.substr(0, equals)), std::string(value)});
        start = end + 1;
    }
}

}  // namespace

std::string percent_encode(std::string_view text) {
    static constexpr char HEX[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(text.size() * 3);
    for (const char c : text) {
        const auto byte = static_cast<unsigned char>(c);
        const bool plain = (byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z') || (byte >= '0' && byte <= '9') ||
                           byte == '-' || byte == '.' || byte == '_' || byte == '~';
        if (plain) {
            out += c;
        } else {
            out += '%';
            out += HEX[byte >> 4];
            out += HEX[byte & 0x0F];
        }
    }
    return out;
}

Target parse_target(const std::string& url) {
    const std::unique_ptr<CURLU, UrlDeleter> parsed(curl_url());
    if (!parsed) throw std::runtime_error("out of memory");
    const CURLUcode code = curl_url_set(parsed.get(), CURLUPART_URL, url.c_str(), 0);
    if (code != CURLUE_OK) throw std::invalid_argument(std::string("not a valid URL: ") + curl_url_strerror(code));

    const std::string scheme = part(parsed.get(), CURLUPART_SCHEME);
    if (scheme != "http" && scheme != "https") throw std::invalid_argument("only http and https URLs can be scanned");

    Target target;
    target.host = part(parsed.get(), CURLUPART_HOST);
    const std::string query = part(parsed.get(), CURLUPART_QUERY);
    curl_url_set(parsed.get(), CURLUPART_QUERY, nullptr, 0);
    curl_url_set(parsed.get(), CURLUPART_FRAGMENT, nullptr, 0);
    target.base = part(parsed.get(), CURLUPART_URL);

    add_pairs(target, Place::Query, query, '&');
    return target;
}

std::string resolve(const std::string& page_url, const std::string& link) {
    const std::unique_ptr<CURLU, UrlDeleter> url(curl_url());
    if (!url) throw std::runtime_error("out of memory");
    if (curl_url_set(url.get(), CURLUPART_URL, page_url.c_str(), 0) != CURLUE_OK) return "";
    // Setting a second address on top of the first resolves it the way a browser would.
    if (!link.empty() && curl_url_set(url.get(), CURLUPART_URL, link.c_str(), CURLU_URLENCODE) != CURLUE_OK) return "";
    return part(url.get(), CURLUPART_URL);
}

void add_form_fields(Target& target, std::string_view data) {
    const std::size_t before = target.inputs.size();
    add_pairs(target, Place::Form, data, '&');
    if (target.inputs.size() == before) throw std::invalid_argument("form data must look like name=value&other=value");
    target.post = true;
}

void add_header(Target& target, std::string_view header) {
    refuse_control_characters(header);
    const std::size_t colon = header.find(':');
    const std::string_view name = trim(header.substr(0, colon));
    if (colon == std::string_view::npos || name.empty() || name.find(' ') != std::string_view::npos) {
        throw std::invalid_argument("a header must look like \"Name: value\"");
    }
    std::string lowered(name);
    for (char& c : lowered) c = (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
    if (lowered == "cookie") throw std::invalid_argument("use --cookie for cookies, so that each is tested by itself");
    if (lowered == "content-length" || lowered == "transfer-encoding") {
        throw std::invalid_argument("the scanner sets " + std::string(name) + " itself");
    }
    target.inputs.push_back({Place::Header, std::string(name), std::string(trim(header.substr(colon + 1)))});
}

void add_cookies(Target& target, std::string_view cookies) {
    refuse_control_characters(cookies);
    const std::size_t before = target.inputs.size();
    add_pairs(target, Place::Cookie, cookies, ';');
    if (target.inputs.size() == before) throw std::invalid_argument("cookies must look like \"name=value; other=value\"");
}

Request build_request(const Target& target, std::size_t input, std::string_view text, bool in_name) {
    Request request;
    request.url = target.base;
    request.post = target.post;
    std::string query;
    std::string cookies;
    const auto append = [](std::string& list, std::string_view separator, const std::string& name, const std::string& value) {
        if (!list.empty()) list += separator;
        list += name + '=' + value;
    };
    for (std::size_t i = 0; i < target.inputs.size(); ++i) {
        const Place place = target.inputs[i].place;
        std::string name = target.inputs[i].name;
        std::string value = target.inputs[i].value;
        if (i == input) (in_name ? name : value) = place == Place::Header ? std::string(text) : percent_encode(text);
        switch (place) {
            case Place::Query: append(query, "&", name, value); break;
            case Place::Form: append(request.body, "&", name, value); break;
            case Place::Cookie: append(cookies, "; ", name, value); break;
            case Place::Header: request.headers.emplace_back(name, value); break;
        }
    }
    if (!query.empty()) request.url += '?' + query;
    if (!cookies.empty()) request.headers.emplace_back("Cookie", cookies);
    return request;
}

}  // namespace cyberscan
