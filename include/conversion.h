#pragma once
#include "types.h"

class Conversion {
    std::vector<Proxy> proxies;
    std::vector<Balancer> balancers;
    std::vector<Rule> rules;
public:
    void add(std::string_view payload);
    std::string generate(std::string_view target, bool force_balancer = false,
                         std::string_view remarks = "") const;
    std::size_t node_count() const { return proxies.size(); }
};
