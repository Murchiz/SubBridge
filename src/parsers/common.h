#pragma once
#include "parser.h"
#include "endpoint.h"
#include "utils.h"
#include "safe_crt.h"
#include <cstring>
#include <cctype>
#include <charconv>
#include <algorithm>
#include <string_view>
#include <format>

inline bool iequals(std::string_view a, std::string_view b) noexcept {
    return std::ranges::equal(a, b, [](char x, char y) {
        return std::tolower(static_cast<unsigned char>(x)) == std::tolower(static_cast<unsigned char>(y));
    });
}

inline std::optional<bool> parse_insecure(std::string_view value) {
    if (value == "1" || iequals(value, "true")) return true;
    if (value == "0" || iequals(value, "false")) return false;
    return std::nullopt;
}

inline std::string json_string_value(std::string_view value) {
    return value.starts_with('"') ? decode_json_string(value.substr(1, value.size() - 2)) : "";
}

inline std::vector<std::string_view> json_objects(std::string_view list) {
    std::vector<std::string_view> objects;
    while (true) {
        const auto start = list.find_first_not_of(" \t\r\n,[");
        if (start == std::string_view::npos || list[start] != '{') break;
        list.remove_prefix(start);
        const auto object = json_value_prefix(list);
        if (object.empty()) break;
        objects.push_back(object);
        list.remove_prefix(object.size());
    }
    return objects;
}

Proxy parse_xray_outbound_obj(std::string_view outbound, std::string_view default_name);

std::vector<Balancer> parse_clash_balancers(std::string_view yaml);
