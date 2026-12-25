#include <catch2/catch_test_macros.hpp>
#include <sstream>

#include "report.hpp"

using namespace cyberscan;

TEST_CASE("text from a server cannot break the report or the terminal") {
    CHECK(escape("say \"hi\" \\ \n") == R"(say \"hi\" \\ \u000a)");
    CHECK(escape("\x1b[2J\xff") == R"(\u001b[2J\u00ff)");
}

TEST_CASE("a result nobody filled in is reported as an error") {
    const ScanResult untouched;
    std::ostringstream out;
    print(out, untouched);
    CHECK(out.str().starts_with("[ERROR]"));
    CHECK(to_json(untouched, "id").find(R"("verdict":"ERROR")") != std::string::npos);
}

TEST_CASE("a finding shows the tested input, but not the login cookie sent with it") {
    ScanResult result;
    result.verdict = Verdict::Vulnerable;
    result.job.place = Place::Form;
    result.job.parameter = "comment";
    result.job.sent = "zq<zqt>";
    result.job.request = {"http://site/post", true, "comment=zq%3Czqt%3E", {{"Cookie", "login=secret"}}};
    std::ostringstream out;
    print(out, result);
    CHECK(out.str().find("POST http://site/post") != std::string::npos);
    CHECK(out.str().find("with this form: zq<zqt>") != std::string::npos);
    const std::string json = to_json(result, "id");
    CHECK(json.find(R"("method":"POST","place":"form","parameter":"comment")") != std::string::npos);
    CHECK((out.str() + json).find("secret") == std::string::npos);
}

TEST_CASE("the summary warns when pages answered with errors") {
    ScanSummary summary;
    summary.not_ok = 3;
    std::ostringstream out;
    print(out, summary);
    CHECK(out.str().find("3 replies were redirects or error pages") != std::string::npos);
}
