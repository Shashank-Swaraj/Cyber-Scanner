#include <catch2/catch_test_macros.hpp>
#include <stdexcept>
#include <string>

#include "cyberscan/detector.hpp"

using namespace cyberscan;

namespace {

const std::string M = "zqtest01";

Inspection inspect(const std::string& body, const std::string& content_type = "text/html") {
    Response response;
    response.status = 200;
    response.content_type = content_type;
    response.body = body;
    return make_html_detector()->inspect(response, M);
}

std::string repeat(const std::string& text, int times) {
    std::string out;
    for (int i = 0; i < times; ++i) out += text;
    return out;
}

}  // namespace

TEST_CASE("input that became code is a finding") {
    CHECK(inspect("<p>Search: " + M + "<" + M + "t></p>").vulnerable);
    CHECK(inspect("<input value=\"" + M + "\" " + M + "a=\"1\">").vulnerable);
    CHECK(inspect("<input value='" + M + "' " + M + "a='1'>").vulnerable);
    CHECK(inspect("<script>var q = '" + M + "</script><" + M + "t>';</script>").vulnerable);
    CHECK(inspect("<!-- " + M + "--><" + M + "t> -->").vulnerable);
    CHECK(inspect("<textarea>" + M + "</textarea><" + M + "t></textarea>").vulnerable);
    CHECK(inspect("<a href=\"javascript:" + M + "\">x</a>").vulnerable);
    CHECK(inspect("<a href=\"  JavaScript:" + M + "\">x</a>").vulnerable);
}

TEST_CASE("input that stayed text is not") {
    const Inspection escaped = inspect("<p>Search: " + M + "&lt;" + M + "t&gt;</p>");
    CHECK_FALSE(escaped.vulnerable);
    CHECK(escaped.reflected);
    CHECK_FALSE(inspect("<input value=\"" + M + "&quot; " + M + "a=&quot;1\">").vulnerable);
    CHECK_FALSE(inspect("<textarea>" + M + "<" + M + "t></textarea>").vulnerable);
    CHECK_FALSE(inspect("<!-- " + M + "<" + M + "t> -->").vulnerable);
    CHECK_FALSE(inspect("<script>var q = '" + M + "<" + M + "t>';</script>").vulnerable);
    CHECK_FALSE(inspect("<p>javascript:" + M + "</p>").vulnerable);
    CHECK_FALSE(inspect("<a href=\"/go?to=javascript:" + M + "\">x</a>").vulnerable);
}

TEST_CASE("the page's own scripts are not a finding") {
    const Inspection result = inspect("<script>alert(1)</script><img onerror=x()><svg onload=y()></svg>");
    CHECK_FALSE(result.vulnerable);
    CHECK_FALSE(result.reflected);
}

TEST_CASE("only pages a browser shows as HTML count") {
    const std::string raw = M + "<" + M + "t>";
    CHECK_FALSE(inspect(raw, "application/json").vulnerable);
    CHECK_FALSE(inspect(raw, "text/plain; charset=utf-8").vulnerable);
    CHECK(inspect(raw, "Text/HTML; charset=utf-8").vulnerable);
    CHECK(inspect(raw, "").vulnerable);
}

TEST_CASE("odd pages do not break the parser") {
    CHECK_FALSE(inspect("").vulnerable);
    CHECK_FALSE(inspect(std::string("\0\xFF<<<>\0", 7)).vulnerable);
    CHECK(inspect(repeat("<div>", 900) + "<" + M + "t>").vulnerable);
}

TEST_CASE("a page built to stall the parser is an error, not a pass") {
    CHECK_THROWS_AS(inspect(repeat("<div>", 400000)), std::runtime_error);
    std::string styles;
    for (int i = 0; i < 5000; ++i) styles += "<b id=" + std::to_string(i) + ">";
    CHECK_THROWS_AS(inspect(styles + repeat("<p>x</p>", 100000)), std::runtime_error);
}

TEST_CASE("input is found wherever the parser's pieces happen to split it") {
    const std::string tag = "<" + M + "t>";
    const std::string link = "<a href=\"javascript:" + M + "\">x</a>";
    for (std::size_t before = 4096 - link.size(); before <= 4097; ++before) {
        INFO("text before the input: " << before);
        CHECK(inspect(std::string(before, 'x') + tag).vulnerable);
        CHECK(inspect(std::string(before, 'x') + link).vulnerable);
        CHECK_FALSE(inspect(std::string(before, 'x') + "&lt;" + M + "t&gt;").vulnerable);
    }
}
