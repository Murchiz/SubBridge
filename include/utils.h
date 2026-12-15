#pragma once
#include <string>
#include <string_view>
#include <vector>
#include <cstdlib>

std::string base64_decode(std::string_view in);
std::string base64_encode(std::string_view in);
std::string url_decode(std::string_view str, bool plus_as_space = true);
std::string url_encode(std::string_view str);
void append_url_encoded(std::string& out, std::string_view value);
std::string json_extract_string(std::string_view json, std::string_view key);
// Locate JSON value boundaries without interpreting nested data.
std::string_view json_value_prefix(std::string_view json);
std::string_view json_extract_member(std::string_view json, std::string_view key);
std::string_view json_extract_object(std::string_view json, std::string_view key);
std::string json_member_string(std::string_view object, std::string_view key);
std::vector<std::string_view> json_array_items(std::string_view array);
int json_extract_int(std::string_view json, std::string_view key);
std::string sanitize_json(std::string_view str);
void append_json_escaped(std::string& out, std::string_view value);
std::string decode_json_string(std::string_view str);
std::vector<std::string> json_extract_string_array(std::string_view json, std::string_view key);
