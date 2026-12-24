#pragma once

#include <string>

#include "source/IPacketSource.h"

namespace pa {

// Le pacotes de um arquivo .pcap (modo offline).
class FileSource : public IPacketSource {
public:
    explicit FileSource(std::string path) : path_(std::move(path)) {}

    bool run(PacketDispatcher& dispatcher) override;

private:
    std::string path_;
};

}  // namespace pa
