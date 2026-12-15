#pragma once
#include "types.h"
#include <string>
#include <string_view>

void copy_limited(char *dst, int cap, const char *src);

struct Upstream {
    std::string body;
    SubMetadata metadata;
};

std::shared_ptr<UpstreamCache> make_upstream_cache(int seconds);
std::shared_ptr<const Upstream> fetch_upstream(const Route& route, int index);
void handle_subconverter(SOCKET c, std::string_view req);
void handle_client(SOCKET c, const Route *rt);
void server_loop(bool loopback_only = false);
