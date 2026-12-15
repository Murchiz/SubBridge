#include "conversion.h"
#include "parser.h"
#include "generator.h"
#include <iterator>
#include <stdexcept>

void Conversion::add(std::string_view payload) {
    if (proxies.empty() && balancers.empty() && rules.empty()) {
        parse_subscription(payload, proxies, balancers, rules);
        return;
    }
    Conversion source;
    parse_subscription(payload, source.proxies, source.balancers, source.rules);
    auto append = [](auto& dst, auto& src) {
        dst.insert(dst.end(), std::make_move_iterator(src.begin()), std::make_move_iterator(src.end()));
    };
    append(proxies, source.proxies);
    append(balancers, source.balancers);
    append(rules, source.rules);
}

std::string Conversion::generate(std::string_view target, bool force_balancer, std::string_view remarks) const {
    if (proxies.empty() && balancers.empty()) {
        throw std::invalid_argument("No convertible nodes in subscription");
    }
    return generate_target(target, proxies, balancers, rules, force_balancer, remarks);
}
