#include <cstdlib>
#include <exception>
#include <iostream>
#include <string>

#include "common.h"
#include "io.h"
#include "net.h"
#include "protocol.h"

namespace {

void Usage(const char* argv0) {
  std::cerr
      << "Usage:\n"
      << "  " << argv0
      << " --party 0 --port <port> --x-share <file> --y-share <file> --triples <file> --out <file> [--verbose]\n"
      << "  " << argv0
      << " --party 1 --host <host> --port <port> --x-share <file> --y-share <file> --triples <file> --out <file> [--verbose]\n";
}

std::string NeedValue(int& i, int argc, char** argv) {
  if (i + 1 >= argc) {
    xtx::Fail(std::string("missing value for argument ") + argv[i]);
  }
  return argv[++i];
}

}  // namespace

int main(int argc, char** argv) {
  try {
    int party = -1;
    std::string host;
    std::uint16_t port = 0;
    std::string x_share_path;
    std::string y_share_path;
    std::string triple_path;
    std::string out_path;
    bool verbose = false;

    for (int i = 1; i < argc; ++i) {
      const std::string arg = argv[i];
      if (arg == "--party") {
        party = std::stoi(NeedValue(i, argc, argv));
      } else if (arg == "--host") {
        host = NeedValue(i, argc, argv);
      } else if (arg == "--port") {
        port = static_cast<std::uint16_t>(std::stoul(NeedValue(i, argc, argv)));
      } else if (arg == "--x-share") {
        x_share_path = NeedValue(i, argc, argv);
      } else if (arg == "--y-share") {
        y_share_path = NeedValue(i, argc, argv);
      } else if (arg == "--triples") {
        triple_path = NeedValue(i, argc, argv);
      } else if (arg == "--out") {
        out_path = NeedValue(i, argc, argv);
      } else if (arg == "--verbose") {
        verbose = true;
      } else if (arg == "--help" || arg == "-h") {
        Usage(argv[0]);
        return 0;
      } else {
        xtx::Fail("unknown argument: " + arg);
      }
    }

    xtx::Check(party == 0 || party == 1, "--party must be 0 or 1");
    xtx::Check(port != 0, "--port is required");
    xtx::Check(!x_share_path.empty(), "--x-share is required");
    xtx::Check(!y_share_path.empty(), "--y-share is required");
    xtx::Check(!triple_path.empty(), "--triples is required");
    xtx::Check(!out_path.empty(), "--out is required");
    if (party == 1) {
      xtx::Check(!host.empty(), "--host is required for party 1");
    }

    const xtx::Matrix x_share = xtx::ReadMatrixShareFile(x_share_path);
    const xtx::Vector y_share = xtx::ReadVectorShareFile(y_share_path);
    const xtx::CorrelatedTripleShare triple_share = xtx::ReadTripleShareFile(triple_path);

    xtx::Channel channel =
        (party == 0) ? xtx::Channel::ListenAndAccept(port)
                     : xtx::Channel::Connect(host, port);

    xtx::ProtocolInputs inputs;
    inputs.party_id = party;
    inputs.x_share = x_share;
    inputs.y_share = y_share;
    inputs.triple_share = triple_share;

    const xtx::ProtocolOutputs outputs =
        xtx::RunCorrelatedXtXXtYProtocol(inputs, &channel, verbose);

    xtx::WriteOutputForStep3(out_path, outputs.xtx_share, outputs.xty_share);

    if (verbose) {
      std::cerr << "Party " << party << ": wrote output to " << out_path << "\n";
    }
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "Error: " << e.what() << "\n";
    Usage(argv[0]);
    return 1;
  }
}
