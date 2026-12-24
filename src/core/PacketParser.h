#pragma once

#include <cstddef>
#include <cstdint>

#include "core/PacketView.h"

namespace pa {

// Decodifica Ethernet/IP/TCP/UDP uma unica vez, para todos os analisadores.
class PacketParser {
public:
    // linkType: valor retornado por pcap_datalink() (DLT_*)
    explicit PacketParser(int linkType) : linkType_(linkType) {}

    // Preenche view.ip e view.transport quando possivel.
    // Os campos brutos (data, capLen, ...) devem ser preenchidos pelo chamador.
    void parse(PacketView& view) const;

private:
    void parseIpv4(const uint8_t* p, size_t len, PacketView& view) const;
    void parseIpv6(const uint8_t* p, size_t len, PacketView& view) const;
    void parseTransport(uint8_t proto, const uint8_t* p, size_t len,
                        PacketView& view) const;

    int linkType_;
};

}  // namespace pa
