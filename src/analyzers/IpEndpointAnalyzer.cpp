#include "analyzers/IpEndpointAnalyzer.h"

#include <iostream>

namespace pa {

void IpEndpointAnalyzer::onPacket(const PacketView& pkt) {
    if (!pkt.ip) {
        ++nonIpPackets_;
        return;
    }
    Stats& s = flows_[{pkt.ip->src, pkt.ip->dst}];
    ++s.packets;
    s.bytes += pkt.origLen;
}

void IpEndpointAnalyzer::onFinish() {
    std::cout << "\n=== " << name() << " ===\n";
    for (const auto& [key, s] : flows_) {
        std::cout << key.first.toString() << " -> " << key.second.toString()
                  << "  pacotes=" << s.packets << " bytes=" << s.bytes << "\n";
    }
    std::cout << "Fluxos unicos: " << flows_.size()
              << " | pacotes sem IP: " << nonIpPackets_ << "\n";
}

}  // namespace pa
