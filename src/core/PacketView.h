#pragma once

#include <arpa/inet.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

namespace pa {

// Endereco IP (v4 ou v6) em formato binario, comparavel e usavel como chave.
struct IpAddress {
    bool isV6 = false;
    std::array<uint8_t, 16> bytes{};  // v4 usa apenas os 4 primeiros bytes

    bool operator==(const IpAddress& o) const {
        return isV6 == o.isV6 && bytes == o.bytes;
    }
    bool operator<(const IpAddress& o) const {
        if (isV6 != o.isV6) return isV6 < o.isV6;
        return bytes < o.bytes;
    }

    std::string toString() const {
        char buf[INET6_ADDRSTRLEN] = {};
        inet_ntop(isV6 ? AF_INET6 : AF_INET, bytes.data(), buf, sizeof(buf));
        return buf;
    }
};

struct IpLayer {
    IpAddress src;
    IpAddress dst;
    uint8_t protocol = 0;  // 6 = TCP, 17 = UDP, ...
};

struct TransportLayer {
    uint8_t protocol = 0;  // 6 = TCP, 17 = UDP
    uint16_t srcPort = 0;
    uint16_t dstPort = 0;
    const uint8_t* payload = nullptr;  // aponta para dentro do buffer do pacote
    size_t payloadLen = 0;
};

// Visao somente leitura de um pacote ja decodificado.
// Os ponteiros sao validos apenas durante a chamada de onPacket().
struct PacketView {
    uint64_t timestampUs = 0;      // microssegundos desde a epoch
    const uint8_t* data = nullptr; // pacote bruto (a partir da camada 2)
    size_t capLen = 0;             // bytes capturados
    size_t origLen = 0;            // tamanho original no fio

    std::optional<IpLayer> ip;               // vazio se nao for IPv4/IPv6
    std::optional<TransportLayer> transport; // vazio se nao for TCP/UDP
};

}  // namespace pa
