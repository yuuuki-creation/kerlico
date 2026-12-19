#pragma once

/// Thin compatibility alias forwarding `kerlico::wg::stack` to the unified
/// `kerlico::ip_stack` library (`src/protocols/ip_stack/`).

#include "../ip_stack/ip_stack.hpp"

namespace kerlico::wg::stack {
using namespace kerlico::ip_stack;
}  // namespace kerlico::wg::stack
