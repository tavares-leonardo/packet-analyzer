#pragma once

#include <string>

#include "source/IPacketSource.h"

namespace pa {

// Captura pacotes de uma interface de rede em tempo real.
// Para com Ctrl+C (SIGINT/SIGTERM), executando finish() normalmente.
class LiveSource : public IPacketSource {
public:
    explicit LiveSource(std::string interfaceName, bool promiscuous = true)
        : iface_(std::move(interfaceName)), promisc_(promiscuous) {}

    bool run(PacketDispatcher& dispatcher) override;

private:
    std::string iface_;
    bool promisc_;
};

}  // namespace pa
