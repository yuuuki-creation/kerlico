#include "../domain.hpp"
#include <cassert>
#include <cstdio>
#include <optional>

using namespace kerlico;

int main() {
    assert(parse_outbound("default") == OutboundChoice::Default);
    assert(parse_outbound("native-v4") == OutboundChoice::NativeV4);
    assert(parse_outbound("native-v6") == OutboundChoice::NativeV6);
    assert(parse_outbound("warp-v4") == OutboundChoice::WarpV4);
    assert(parse_outbound("warp-v6") == OutboundChoice::WarpV6);
    assert(parse_outbound("landing") == OutboundChoice::Landing);
    assert(!parse_outbound("bogus").has_value());

    assert(std::string(exit_tag(Exit::Landing)) == "landing");
    assert(std::string(exit_tag(Exit::NativeV4)) == "native-v4");

    Destination d{"example.test", 443, Transport::Tcp};
    assert(d.host == "example.test" && d.port == 443 && d.transport == Transport::Tcp);
    std::printf("core tests ok\n");
    return 0;
}
