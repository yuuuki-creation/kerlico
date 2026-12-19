#pragma once

/// Thin compatibility alias forwarding `kerlico::openvpn::stack` to the unified
/// `kerlico::ip_stack` library (`src/protocols/ip_stack/`).

#include "../ip_stack/ip_stack.hpp"

namespace kerlico::openvpn::stack {
using namespace kerlico::ip_stack;
}  // namespace kerlico::openvpn::stack
