#pragma once

#include "core/PacketDispatcher.h"

namespace pa {

// Origem de pacotes (arquivo pcap, interface de rede, ...).
class IPacketSource {
public:
    virtual ~IPacketSource() = default;

    // Le todos os pacotes da origem e os entrega ao dispatcher.
    // Retorna true se terminou sem erro.
    virtual bool run(PacketDispatcher& dispatcher) = 0;
};

}  // namespace pa
