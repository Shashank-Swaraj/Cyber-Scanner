#include <catch2/catch_test_macros.hpp>
#include <stdexcept>
#include <string>
#include <utility>

#include "url.hpp"

using namespace cyberscan;

TEST_CASE("percent_encode leaves only characters that are safe in a URL") {
    CHECK(percent_encode("abc-XYZ_0.9~") == "abc-XYZ_0.9~");
    CHECK(percent_encode("\" onmouseover=alert(1)") == "%22%20onmouseover%3Dalert%281%29");
    CHECK(percent_encode("a&b=c#d%\r") == "a%26b%3Dc%23d%25%0D");
    CHECK(percent_encode("\xC3\xA9") == "%C3%A9");  // é in UTF-8
}

TEST_CASE("parse_target splits the address and its parameters") {
    const Target target = parse_target("http://example.com:8080/find?q=a%20b&empty=&flag#top");
    CHECK(target.base == "http://example.com:8080/find");
    CHECK(target.host == "example.com");
    REQUIRE(target.inputs.size() == 3);
    CHECK((target.inputs[0].name == "q" && target.inputs[0].value == "a%20b"));
    CHECK((target.inputs[1].name == "empty" && target.inputs[1].value.empty()));
    CHECK((target.inputs[2].name == "flag" && target.inputs[2].value.empty()));
}

TEST_CASE("parse_target is not fooled about the host") {
    CHECK(parse_target("http://localhost@evil.example/?q=1").host == "evil.example");
    CHECK(parse_target("http://localhost.evil.example/?q=1").host == "localhost.evil.example");
}

TEST_CASE("parse_target refuses what it cannot scan") {
    CHECK_THROWS_AS(parse_target("example.com/?q=1"), std::invalid_argument);
    CHECK_THROWS_AS(parse_target("ftp://example.com/?q=1"), std::invalid_argument);
    CHECK_THROWS_AS(parse_target("file:///etc/passwd?q=1"), std::invalid_argument);
    CHECK_THROWS_AS(parse_target(""), std::invalid_argument);
    CHECK(parse_target("http://example.com/").inputs.empty());
}

TEST_CASE("build_request changes one input and keeps the rest") {
    const Target target = parse_target("http://example.com/?a=1&b=2&c=3");
    const Request request = build_request(target, 1, "<x y>");
    CHECK(request.url == "http://example.com/?a=1&b=%3Cx%20y%3E&c=3");
    CHECK_FALSE(request.post);
    CHECK(request.headers.empty());
    CHECK(build_request(target, 1, "<x>", true).url == "http://example.com/?a=1&%3Cx%3E=2&c=3");
}

TEST_CASE("build_request puts every kind of input in its own place") {
    Target target = parse_target("http://example.com/?a=1");
    add_form_fields(target, "b=2&c=3");
    add_header(target, "Referer:  here ");
    add_cookies(target, "d=4; e=5");
    REQUIRE(target.inputs.size() == 6);

    const Request form = build_request(target, 2, "x&y");
    CHECK(form.post);
    CHECK(form.url == "http://example.com/?a=1");
    CHECK(form.body == "b=2&c=x%26y");
    REQUIRE(form.headers.size() == 2);
    CHECK(form.headers[0] == std::pair<std::string, std::string>("Referer", "here"));
    CHECK(form.headers[1] == std::pair<std::string, std::string>("Cookie", "d=4; e=5"));

    CHECK(build_request(target, 3, "<x y>").headers[0].second == "<x y>");  // headers have no encoding
    CHECK(build_request(target, 5, "a;b").headers[1].second == "d=4; e=a%3Bb");
}

TEST_CASE("headers, cookies and form data that cannot be sent are refused") {
    Target target = parse_target("http://example.com/");
    CHECK_THROWS_AS(add_header(target, "no colon"), std::invalid_argument);
    CHECK_THROWS_AS(add_header(target, ": empty name"), std::invalid_argument);
    CHECK_THROWS_AS(add_header(target, "A: b\r\nInjected: yes"), std::invalid_argument);
    CHECK_THROWS_AS(add_header(target, "COOKIE: a=1"), std::invalid_argument);
    CHECK_THROWS_AS(add_header(target, "Content-Length: 5"), std::invalid_argument);
    CHECK_THROWS_AS(add_cookies(target, "a=1\nb=2"), std::invalid_argument);
    CHECK_THROWS_AS(add_cookies(target, ";"), std::invalid_argument);
    CHECK_THROWS_AS(add_form_fields(target, "=1"), std::invalid_argument);
    CHECK(target.inputs.empty());
}

TEST_CASE("resolve follows links the way a browser does") {
    CHECK(resolve("http://a.example/dir/page?x=1", "send") == "http://a.example/dir/send");
    CHECK(resolve("http://a.example/dir/page", "/send?y=2") == "http://a.example/send?y=2");
    CHECK(resolve("http://a.example/dir/page", "//b.example/") == "http://b.example/");
    CHECK(resolve("http://a.example/dir/page", "https://b.example/x") == "https://b.example/x");
    CHECK(resolve("http://a.example/dir/page?x=1", "") == "http://a.example/dir/page?x=1");
}
