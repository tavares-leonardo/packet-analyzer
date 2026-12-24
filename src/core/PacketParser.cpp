#include "core/PacketParser.h"

#include <pcap/pcap.h>

#include <cstring>

namespace pa {

namespace {
constexpr uint16_t kEtherIpv4 = 0x0800;
constexpr uint16_t kEtherIpv6 = 0x86DD;
constexpr uint16_t kEtherVlan = 0x8100;
constexpr uint16_t kEtherQinQ = 0x88A8;

inline uint16_t be16(const uint8_t* p) {
    return static_cast<uint16_t>((p[0] << 8) | p[1]);
}
}  // namespace

void PacketParser::parse(PacketView& view) const {
    const uint8_t* p = view.data;
    size_t len = view.capLen;
    uint16_t etherType = 0;

    switch (linkType_) {
        case DLT_EN10MB: {
            if (len < 14) return;
            etherType = be16(p + 12);
            p += 14;
            len -= 14;
            // Pula tags VLAN (802.1Q / QinQ)
            while ((etherType == kEtherVlan || etherType == kEtherQinQ) &&
                   len >= 4) {
                etherType = be16(p + 2);
                p += 4;
                len -= 4;
            }
            break;
        }
        case DLT_LINUX_SLL: {  // "any" interface
            if (len < 16) return;
            etherType = be16(p + 14);
            p += 16;
            len -= 16;
            break;
        }
        case DLT_RAW: {  // comeca direto no IP
            if (len < 1) return;
            etherType = ((p[0] >> 4) == 6) ? kEtherIpv6 : kEtherIpv4;
            break;
        }
        default:
            return;  // link-layer nao suportado
    }

    if (etherType == kEtherIpv4)
        parseIpv4(p, len, view);
    else if (etherType == kEtherIpv6)
        parseIpv6(p, len, view);
}

void PacketParser::parseIpv4(const uint8_t* p, size_t len,
                             PacketView& view) const {
    if (len < 20 || (p[0] >> 4) != 4) return;
    const size_t ihl = static_cast<size_t>(p[0] & 0x0F) * 4;
    if (ihl < 20 || len < ihl) return;

    IpLayer ip;
    ip.protocol = p[9];
    ip.src.isV6 = false;
    ip.dst.isV6 = false;
    std::memcpy(ip.src.bytes.data(), p + 12, 4);
    std::memcpy(ip.dst.bytes.data(), p + 16, 4);
    view.ip = ip;

    // Fragmentos que nao sao o primeiro nao tem cabecalho de transporte
    const uint16_t fragField = be16(p + 6);
    if ((fragField & 0x1FFF) != 0) return;

    parseTransport(ip.protocol, p + ihl, len - ihl, view);
}

void PacketParser::parseIpv6(const uint8_t* p, size_t len,
                             PacketView& view) const {
    if (len < 40 || (p[0] >> 4) != 6) return;

    IpLayer ip;
    ip.protocol = p[6];  // next header (extension headers nao tratados ainda)
    ip.src.isV6 = true;
    ip.dst.isV6 = true;
    std::memcpy(ip.src.bytes.data(), p + 8, 16);
    std::memcpy(ip.dst.bytes.data(), p + 24, 16);
    view.ip = ip;

    parseTransport(ip.protocol, p + 40, len - 40, view);
}

void PacketParser::parseTransport(uint8_t proto, const uint8_t* p, size_t len,
                                  PacketView& view) const {
    TransportLayer t;
    t.protocol = proto;

    if (proto == IPPROTO_TCP) {
        if (len < 20) return;
        const size_t hdr = static_cast<size_t>(p[12] >> 4) * 4;
        if (hdr < 20 || len < hdr) return;
        t.srcPort = be16(p);
        t.dstPort = be16(p + 2);
        t.payload = p + hdr;
        t.payloadLen = len - hdr;
    } else if (proto == IPPROTO_UDP) {
        if (len < 8) return;
        t.srcPort = be16(p);
        t.dstPort = be16(p + 2);
        t.payload = p + 8;
        t.payloadLen = len - 8;
    } else {
        return;
    }
    view.transport = t;
}

}  // namespace pa
