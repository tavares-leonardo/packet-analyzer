#pragma once

#include "core/PacketView.h"

namespace pa {

// Interface que todo analisador implementa.
// Um analisador nunca conhece outro analisador.
class IPacketAnalyzer {
public:
    virtual ~IPacketAnalyzer() = default;

    virtual const char* name() const = 0;

    virtual void onStart() {}
    virtual void onPacket(const PacketView& pkt) = 0;
    virtual void onFinish() {}  // bom lugar para imprimir o resumo
};

}  // namespace pa
