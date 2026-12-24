#include <cstring>
#include <iostream>
#include <memory>

#include "analyzers/IpEndpointAnalyzer.h"
#include "core/PacketDispatcher.h"
#include "source/FileSource.h"
#include "source/IPacketSource.h"
#include "source/LiveSource.h"

static void usage(const char* prog) {
    std::cerr << "Uso:\n"
              << "  " << prog << " -r <arquivo.pcap>   (offline)\n"
              << "  " << prog << " -i <interface>      (tempo real)\n";
}

int main(int argc, char** argv) {
    if (argc != 3) {
        usage(argv[0]);
        return 1;
    }

    std::unique_ptr<pa::IPacketSource> source;
    if (std::strcmp(argv[1], "-r") == 0) {
        source = std::make_unique<pa::FileSource>(argv[2]);
    } else if (std::strcmp(argv[1], "-i") == 0) {
        source = std::make_unique<pa::LiveSource>(argv[2]);
    } else {
        usage(argv[0]);
        return 1;
    }

    pa::PacketDispatcher dispatcher;
    dispatcher.add(std::make_unique<pa::IpEndpointAnalyzer>());
    // Novos analisadores entram aqui:
    // dispatcher.add(std::make_unique<pa::Dnp3Analyzer>());
    // dispatcher.add(std::make_unique<pa::DnsAnalyzer>());

    return source->run(dispatcher) ? 0 : 2;
}
