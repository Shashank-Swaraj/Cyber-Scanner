#include <catch2/catch_test_macros.hpp>
#include <string>

#include "forms.hpp"

using namespace cyberscan;

namespace {

FoundForms forms_in(const std::string& html, const std::string& content_type = "text/html") {
    Response page;
    page.content_type = content_type;
    page.body = html;
    return find_forms(page, "http://site.example/shop/page?id=7");
}

/// The fields as "name=value name=value".
std::string fields(const Target& target) {
    std::string out;
    for (const Input& input : target.inputs) out += (out.empty() ? "" : " ") + input.name + '=' + input.value;
    return out;
}

}  // namespace

TEST_CASE("a form becomes a request with its address, method and fields") {
    const auto [targets, skipped] = forms_in(
        "<form action=send method=POST><input name=who><input type=hidden name=token value='a b'>"
        "<textarea name=text>hi</textarea><button name=go value=1>Go</button></form>");
    REQUIRE(targets.size() == 1);
    CHECK(skipped.empty());
    CHECK(targets[0].base == "http://site.example/shop/send");
    CHECK(targets[0].host == "site.example");
    CHECK(targets[0].post);
    CHECK(targets[0].inputs[0].place == Place::Form);
    CHECK(fields(targets[0]) == "who=test token=a%20b text=hi go=1");
}

TEST_CASE("a GET form replaces the address's own parameters, a POST form keeps them") {
    const auto [targets, skipped] = forms_in(
        "<form action='/find?old=1'><input name=q></form><form action='/add?list=2' method=post><input name=q></form>");
    REQUIRE(targets.size() == 2);
    CHECK_FALSE(targets[0].post);
    CHECK(targets[0].base == "http://site.example/find");
    CHECK(fields(targets[0]) == "q=test");
    CHECK(targets[0].inputs[0].place == Place::Query);
    CHECK(fields(targets[1]) == "list=2 q=test");
    CHECK(targets[1].inputs[0].place == Place::Query);
    CHECK(targets[1].inputs[1].place == Place::Form);
}

TEST_CASE("fields that a browser would not send are left out") {
    const auto targets = forms_in(
        "<form><input value=nameless><input name=off disabled><input name=pic type=file><input name=r type=reset>"
        "<input name=size type=radio value=s><input name=size type=radio value=m><input name=ok type=checkbox>"
        "<select name=c><option value=1>A<option value=2 selected>B</select>"
        "<select name=d><option>First</option><option>Second</option></select></form>").targets;
    REQUIRE(targets.size() == 1);
    CHECK(targets[0].base == "http://site.example/shop/page");
    CHECK(fields(targets[0]) == "size=s ok=on c=2 d=First");
}

TEST_CASE("fields belong to the form they name, or else to the one around them") {
    const auto targets = forms_in(
        "<input name=stray><input name=late form=b><form id=a><input name=one><input name=moved form=b></form>"
        "<form id=b><div><input name=two></div></form>").targets;
    REQUIRE(targets.size() == 2);
    CHECK(fields(targets[0]) == "one=test");
    CHECK(fields(targets[1]) == "two=test late=test moved=test");
}

TEST_CASE("a page can change where its forms go with <base>") {
    const auto targets = forms_in("<base href='https://other.example/x/'><form action=y><input name=q></form><form><input name=q></form>").targets;
    REQUIRE(targets.size() == 2);
    CHECK(targets[0].base == "https://other.example/x/y");
    CHECK(targets[1].host == "site.example");
}

TEST_CASE("forms that cannot be tested are reported, not dropped in silence") {
    const auto [targets, skipped] = forms_in(
        "<form method=post enctype=multipart/form-data><input name=q></form><form action='javascript:go()'><input name=q></form>"
        "<form action=/empty></form><form method=dialog><button name=x>Close</button></form>");
    CHECK(targets.empty());
    REQUIRE(skipped.size() == 3);
    CHECK(skipped[0].find("multipart/form-data is not supported") != std::string::npos);
    CHECK(skipped[1].find("not a web address") != std::string::npos);
    CHECK(skipped[2].find("no fields") != std::string::npos);
}

TEST_CASE("a hostile page cannot decide how much work the scanner does") {
    std::string many_fields = "<form>";
    for (int i = 0; i < 30000; ++i) many_fields += "<input name=f" + std::to_string(i) + ">";
    const FoundForms wide = forms_in(many_fields + "</form><form><input name=q></form>");
    CHECK(wide.targets.size() == 1);
    REQUIRE(wide.skipped.size() == 1);
    CHECK(wide.skipped[0].find("too many fields") != std::string::npos);

    std::string many_forms;
    for (int i = 0; i < 30000; ++i) many_forms += "<form><input name=q></form>";
    const FoundForms tall = forms_in(many_forms);
    CHECK(tall.targets.size() == 50);
    REQUIRE(tall.skipped.size() == 1);
    CHECK(tall.skipped[0].find("29950 forms") != std::string::npos);

}

TEST_CASE("only HTML pages are searched for forms") {
    CHECK(forms_in("<form><input name=q></form>", "application/json").targets.empty());
}
