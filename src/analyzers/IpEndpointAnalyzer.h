#pragma once

#include <cstdint>
#include <map>
#include <utility>

#include "core/IPacketAnalyzer.h"

namespace pa {

// Guarda os pares (IP origem, IP destino) vistos e quantos pacotes/bytes
// cada par trocou.
class IpEndpointAnalyzer : public IPacketAnalyzer {
public:
    struct Stats {
        uint64_t packets = 0;
        uint64_t bytes = 0;
    };
    using Key = std::pair<IpAddress, IpAddress>;  // (src, dst)

    const char* name() const override { return "IpEndpointAnalyzer"; }

    void onPacket(const PacketView& pkt) override;
    void onFinish() override;

    const std::map<Key, Stats>& flows() const { return flows_; }

private:
    std::map<Key, Stats> flows_;
    uint64_t nonIpPackets_ = 0;
};

}  // namespace pa
