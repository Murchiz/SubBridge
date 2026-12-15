#include "utils.h"
#include "types.h"
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <cctype>
#include <charconv>
#include <array>
#include <algorithm>

namespace {

constexpr auto make_base64_decode_table() {
    std::array<int8_t, 256> table{};
    table.fill(-1);
    constexpr std::string_view chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (size_t i = 0; i < chars.size(); ++i) {
        table[static_cast<unsigned char>(chars[i])] = static_cast<int8_t>(i);
    }
    table[static_cast<unsigned char>('-')] = 62;
    table[static_cast<unsigned char>('_')] = 63;
    return table;
}

constexpr auto B64_DECODE_TABLE = make_base64_decode_table();
constexpr std::string_view B64_ENCODE_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

std::string utf16_to_utf8(uint32_t cp) {
    std::string out;
    if (cp <= 0x7F) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FF) {
        out.push_back(static_cast<char>(0xC0 | ((cp >> 6) & 0x1F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0xFFFF) {
        out.push_back(static_cast<char>(0xE0 | ((cp >> 12) & 0x0F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0x10FFFF) {
        out.push_back(static_cast<char>(0xF0 | ((cp >> 18) & 0x07)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
    return out;
}

} // namespace

std::string base64_decode(std::string_view in) {
    std::string out;
    out.reserve(in.size() * 3 / 4);
    std::uint32_t val = 0;
    int valb = -8;
    for (char c : in) {
        int8_t d = B64_DECODE_TABLE[static_cast<unsigned char>(c)];
        if (d == -1) continue;
        val = (val << 6) + d;
        valb += 6;
        if (valb >= 0) {
            out.push_back(static_cast<char>((val >> valb) & 0xFF));
            valb -= 8;
        }
    }
    return out;
}

std::string url_decode(std::string_view str, bool plus_as_space) {
    std::string ret;
    ret.reserve(str.size());
    for (size_t i = 0; i < str.length(); ++i) {
        if (str[i] == '%') {
            if (i + 2 < str.length()) {
                unsigned int v = 0;
                auto [ptr, ec] = std::from_chars(str.data() + i + 1, str.data() + i + 3, v, 16);
                if (ec == std::errc{}) {
                    ret += static_cast<char>(v);
                    i += 2;
                } else {
                    ret += str[i];
                }
            } else {
                ret += str[i];
            }
        } else if (str[i] == '+' && plus_as_space) {
            ret += ' ';
        } else {
            ret += str[i];
        }
    }
    return ret;
}

std::string base64_encode(std::string_view in) {
    std::string out;
    out.resize_and_overwrite((in.size() + 2) / 3 * 4, [in](char* dst, size_t) noexcept {
        const auto* bytes = reinterpret_cast<const unsigned char*>(in.data());
        size_t i = 0, j = 0;
        const auto alphabet = B64_ENCODE_CHARS;
        for (; i + 3 <= in.size(); i += 3) {
            const unsigned block = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
            dst[j++] = alphabet[block >> 18];
            dst[j++] = alphabet[(block >> 12) & 63];
            dst[j++] = alphabet[(block >> 6) & 63];
            dst[j++] = alphabet[block & 63];
        }
        if (i < in.size()) {
            const bool two = i + 1 < in.size();
            const unsigned block = (bytes[i] << 8) | (two ? bytes[i + 1] : 0);
            dst[j++] = alphabet[block >> 10];
            dst[j++] = alphabet[(block >> 4) & 63];
            dst[j++] = two ? alphabet[(block & 15) << 2] : '=';
            dst[j++] = '=';
        }
        return j;
    });
    return out;
}

std::string url_encode(std::string_view value) {
    std::string escaped;
    escaped.reserve(value.size());
    append_url_encoded(escaped, value);
    return escaped;
}

void append_url_encoded(std::string& out, std::string_view value) {
    constexpr char hex[] = "0123456789ABCDEF";
    size_t start = 0;
    for (size_t i = 0; i < value.size(); ++i) {
        const auto c = static_cast<unsigned char>(value[i]);
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
            c == '-' || c == '_' || c == '.' || c == '~') continue;
        out += value.substr(start, i - start);
        out += '%';
        out += hex[c >> 4];
        out += hex[c & 15];
        start = i + 1;
    }
    out += value.substr(start);
}

std::string decode_json_string(std::string_view str) {
    std::string res;
    res.reserve(str.length());
    for (size_t i = 0; i < str.length(); i++) {
        if (str[i] == '\\' && i + 1 < str.length()) {
            char next = str[i + 1];
            if (next == '"') { res += '"'; i++; }
            else if (next == '\\') { res += '\\'; i++; }
            else if (next == '/') { res += '/'; i++; }
            else if (next == 'b') { res += '\b'; i++; }
            else if (next == 'f') { res += '\f'; i++; }
            else if (next == 'n') { res += '\n'; i++; }
            else if (next == 'r') { res += '\r'; i++; }
            else if (next == 't') { res += '\t'; i++; }
            else if (next == 'u' && i + 5 < str.length()) {
                uint32_t cp = 0;
                auto [ptr, ec] = std::from_chars(str.data() + i + 2, str.data() + i + 6, cp, 16);
                if (ec == std::errc{}) {
                    i += 5;
                    if (cp >= 0xD800 && cp <= 0xDBFF && i + 6 < str.length() && str[i + 1] == '\\' && str[i + 2] == 'u') {
                        uint32_t low = 0;
                        auto [ptr2, ec2] = std::from_chars(str.data() + i + 3, str.data() + i + 7, low, 16);
                        if (ec2 == std::errc{} && low >= 0xDC00 && low <= 0xDFFF) {
                            cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                            i += 6;
                        }
                    }
                    res += utf16_to_utf8(cp);
                } else {
                    res += '\\';
                }
            } else {
                res += '\\';
            }
        } else {
            res += str[i];
        }
    }
    return res;
}

std::string json_extract_string(std::string_view json, std::string_view key) {
    return json_member_string(json, key);
}

std::string_view json_value_prefix(std::string_view json) {
    size_t first = json.find_first_not_of(" \t\r\n");
    if (first == std::string_view::npos) return {};
    json.remove_prefix(first);
    auto string_end = [&](size_t start) -> size_t {
        for (size_t i = start + 1; i < json.size(); ++i) {
            if (json[i] == '\\') ++i;
            else if (json[i] == '"') return i;
        }
        return std::string_view::npos;
    };
    if (json.front() == '"') {
        size_t end = string_end(0);
        return end == std::string_view::npos ? std::string_view{} : json.substr(0, end + 1);
    }
    if (json.front() != '{' && json.front() != '[') {
        return json.substr(0, json.find_first_of(" \t\r\n,]}:"));
    }

    std::string closing;
    for (size_t i = 0; i < json.size(); ++i) {
        if (json[i] == '{') closing += '}';
        else if (json[i] == '[') closing += ']';
        else if (json[i] == '"') {
            i = string_end(i);
            if (i == std::string_view::npos) return {};
        } else if (json[i] == '}' || json[i] == ']') {
            if (json[i] != closing.back()) return {};
            closing.pop_back();
            if (closing.empty()) return json.substr(0, i + 1);
        }
    }
    return {};
}

std::string_view json_extract_member(std::string_view json, std::string_view key) {
    auto pos = json.find_first_not_of(" \t\r\n");
    if (pos == std::string_view::npos || json[pos] != '{') return {};
    json.remove_prefix(pos + 1);
    while (true) {
        const auto name = json_value_prefix(json);
        if (!name.starts_with('"')) return {};
        pos = json.find_first_not_of(" \t\r\n", name.data() - json.data() + name.size());
        if (pos == std::string_view::npos || json[pos] != ':') return {};
        json.remove_prefix(pos + 1);
        const auto value = json_value_prefix(json);
        if (value.empty()) return {};
        if (name.substr(1, name.size() - 2) == key) return value;
        pos = json.find_first_not_of(" \t\r\n", value.data() - json.data() + value.size());
        if (pos == std::string_view::npos || json[pos] != ',') return {};
        json.remove_prefix(pos + 1);
    }
}

std::string_view json_extract_object(std::string_view json, std::string_view key) {
    auto value = json_extract_member(json, key);
    return value.starts_with('{') ? value : std::string_view{};
}

std::string json_member_string(std::string_view object, std::string_view key) {
    const auto value = json_extract_member(object, key);
    return value.starts_with('"') ? decode_json_string(value.substr(1, value.size() - 2)) : "";
}

std::vector<std::string_view> json_array_items(std::string_view array) {
    std::vector<std::string_view> items;
    if (!array.starts_with('[')) return items;
    array.remove_prefix(1);
    while (true) {
        const auto value = json_value_prefix(array);
        if (value.empty()) break;
        items.push_back(value);
        const auto comma = array.find_first_not_of(" \t\r\n", value.data() - array.data() + value.size());
        if (comma == std::string_view::npos || array[comma] != ',') break;
        array.remove_prefix(comma + 1);
    }
    return items;
}

int json_extract_int(std::string_view json, std::string_view key) {
    const auto value = json_extract_member(json, key);
    if (value.empty()) return 0;
    int number = 0;
    const auto end = value.data() + value.size();
    const auto [ptr, ec] = std::from_chars(value.data(), end, number);
    return ec == std::errc{} && ptr == end ? number : 0;
}

std::string sanitize_json(std::string_view str) {
    std::string res;
    res.reserve(str.size());
    append_json_escaped(res, str);
    return res;
}

void append_json_escaped(std::string& out, std::string_view value) {
    constexpr char hex[] = "0123456789abcdef";
    size_t start = 0;
    for (size_t i = 0; i < value.size(); ++i) {
        const auto c = static_cast<unsigned char>(value[i]);
        if (c >= 0x20 && c != '"' && c != '\\') continue;
        out += value.substr(start, i - start);
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                out += "\\u00";
                out += hex[c >> 4];
                out += hex[c & 15];
        }
        start = i + 1;
    }
    out += value.substr(start);
}

std::vector<std::string> json_extract_string_array(std::string_view json, std::string_view key) {
    std::vector<std::string> result;
    for (const auto item : json_array_items(json_extract_member(json, key))) {
        if (item.starts_with('"')) result.push_back(decode_json_string(item.substr(1, item.size()-2)));
    }
    return result;
}

