#pragma once

#include <string>

#include "common.h"
#include "net.h"

namespace xtx {

struct ProtocolInputs {
  int party_id = -1;
  Matrix x_share;
  Vector y_share;
  CorrelatedTripleShare triple_share;
};

struct ProtocolOutputs {
  Matrix xtx_share;
  Vector xty_share;
};

ProtocolOutputs RunCorrelatedXtXXtYProtocol(const ProtocolInputs& in,
                                            Channel* channel,
                                            bool verbose);

}  // namespace xtx
