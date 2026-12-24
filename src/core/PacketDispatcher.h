#pragma once

#include <memory>
#include <vector>

#include "core/IPacketAnalyzer.h"

namespace pa {

// Mantem a lista de analisadores e entrega cada pacote a todos eles.
// Uma excecao em um analisador nao afeta os demais.
class PacketDispatcher {
public:
    void add(std::unique_ptr<IPacketAnalyzer> analyzer);

    void start();
    void dispatch(const PacketView& pkt);
    void finish();

private:
    std::vector<std::unique_ptr<IPacketAnalyzer>> analyzers_;
};

}  // namespace pa
