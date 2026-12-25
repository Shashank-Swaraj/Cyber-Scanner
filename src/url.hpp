#pragma once

#include <cstddef>
#include <string>
#include <string_view>

#include "cyberscan/types.hpp"

namespace cyberscan {

/// Encodes everything except letters, digits and - . _ ~ (RFC 3986), so any text fits in a URL.
std::string percent_encode(std::string_view text);

// The functions below throw std::invalid_argument with a readable reason if the text is not valid.

/// Splits an http(s) URL.
Target parse_target(const std::string& url);

/// The full address of a link found on a page, or an empty string if it cannot be one.
std::string resolve(const std::string& page_url, const std::string& link);

/// Adds the fields of "a=1&b=2" and makes the target a POST request.
void add_form_fields(Target& target, std::string_view data);

/// Adds "Name: value".
void add_header(Target& target, std::string_view header);

/// Adds the cookies of "a=1; b=2".
void add_cookies(Target& target, std::string_view cookies);

/// The target's request with one input's value (or name) replaced; the others stay as they were.
/// The text is percent-encoded for its place, except in headers, which have no encoding.
Request build_request(const Target& target, std::size_t input, std::string_view text, bool in_name = false);

}  // namespace cyberscan
