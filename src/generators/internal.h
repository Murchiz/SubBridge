#pragma once
#include "common.h"

struct V2raynType {
    std::string_view name;
    int number;
};

V2raynType v2rayn_type(std::string_view proto);

// Both clients put unpadded Base64URL JSON in one URL path segment.
inline void append_internal_link(std::string& out, std::string_view prefix, std::string_view json) {
    auto encoded = base64_encode(json);
    std::ranges::replace(encoded, '+', '-');
    std::ranges::replace(encoded, '/', '_');
    encoded.resize(encoded.find_last_not_of('=') + 1);
    out += prefix;
    out += encoded;
    out += '\n';
}

inline void add_json_string(std::string& object, std::string_view key, std::string_view value) {
    if (value.empty()) return;
    if (object.back() != '{') object += ',';
    append_json_string(object, key);
    object += ':';
    append_json_string(object, value);
}

inline bool valid_endpoint(const Proxy& p) {
    return p.server[0] && p.port > 0 && p.port <= 65535;
}

inline bool is_custom_xray_server(std::string_view outbound) {
    const auto proto = json_member_string(outbound, "protocol");
    return !proto.empty() && proto != "freedom" && proto != "blackhole" &&
           proto != "dns" && proto != "loopback";
}

struct HysteriaObfs {
    std::string type, password;
    int min_packet_size = 0, max_packet_size = 0;
};

inline HysteriaObfs hysteria2_obfs(const Proxy& p) {
    if (p.obfs[0]) return {p.obfs, p.obfs_pass};
    for (auto mask : json_array_items(json_extract_member(p.finalmask, "udp"))) {
        if (json_member_string(mask, "type") != "salamander") continue;
        const auto settings = json_extract_object(mask, "settings");
        const auto packet_size = json_member_string(settings, "packetSize");
        HysteriaObfs obfs{packet_size.empty() ? "salamander" : "gecko", json_member_string(settings, "password")};
        if (const auto dash = packet_size.find('-'); dash != std::string::npos) {
            int min = 0, max = 0;
            const auto middle = packet_size.data() + dash, end = packet_size.data() + packet_size.size();
            const auto first = std::from_chars(packet_size.data(), middle, min);
            const auto second = std::from_chars(middle + 1, end, max);
            if (first.ec == std::errc{} && first.ptr == middle &&
                second.ec == std::errc{} && second.ptr == end && 0 < min && min <= max && max <= 2048) {
                obfs.min_packet_size = min;
                obfs.max_packet_size = max;
            }
        }
        return obfs;
    }
    return {};
}
