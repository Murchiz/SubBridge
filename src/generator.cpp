#include "generators/common.h"

std::string generate_target(std::string_view target, const std::vector<Proxy>& proxies,
                            const std::vector<Balancer>& balancers, const std::vector<Rule>& rules,
                            bool force_balancer, std::string_view remarks) {
    if (target == "clash") return gen_clash(proxies, rules, balancers, force_balancer);
    if (target == "singbox-pc" || target == "sing-box-pc") return gen_singbox(proxies, "pc", rules, balancers, force_balancer);
    if (target == "singbox-android" || target == "sing-box-android") return gen_singbox(proxies, "android", rules, balancers, force_balancer);
    if (target == "xray-one" || target == "xray-json" || target == "v2ray-json") return gen_xray(proxies, remarks, rules);
    if (target == "xray-jsons") return gen_xray_jsons(proxies, balancers, rules);
    if (target == "xray" || target == "v2ray") return gen_v2ray(proxies);
    if (target == "v2rayn") return gen_v2rayn(proxies);
    if (target == "throne") return gen_throne(proxies);
    if (target == "throne_json") return gen_throne_json(proxies);
    if (target == "v2rayn_outbound") return gen_v2rayn_outbound(proxies, balancers, force_balancer);
    throw std::invalid_argument("Unsupported conversion target");
}
