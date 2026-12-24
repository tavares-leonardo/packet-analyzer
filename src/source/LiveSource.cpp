#include "source/LiveSource.h"

#include <pcap/pcap.h>

#include <atomic>
#include <csignal>
#include <signal.h>
#include <iostream>

#include "core/PacketParser.h"

namespace pa {

namespace {
std::atomic<bool> g_stop{false};
volatile pcap_t* g_handle = nullptr;

// pcap_breakloop() e seguro de chamar dentro de um signal handler e
// tambem acorda um pcap_next_ex() que esteja bloqueado.
void onSignal(int) {
    g_stop = true;
    if (g_handle) pcap_breakloop(const_cast<pcap_t*>(g_handle));
}
}  // namespace

bool LiveSource::run(PacketDispatcher& dispatcher) {
    constexpr int kSnapLen = 65535;  // captura o pacote inteiro
    constexpr int kTimeoutMs = 100;  // permite checar g_stop periodicamente

    char errbuf[PCAP_ERRBUF_SIZE] = {};
    pcap_t* handle = pcap_open_live(iface_.c_str(), kSnapLen, promisc_ ? 1 : 0,
                                    kTimeoutMs, errbuf);
    if (!handle) {
        std::cerr << "Erro ao abrir interface '" << iface_ << "': " << errbuf
                  << "\n(dica: precisa de root ou CAP_NET_RAW)\n";
        return false;
    }

    g_stop = false;
    g_handle = handle;
    struct sigaction sa {};
    sa.sa_handler = onSignal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;  // sem SA_RESTART: a captura bloqueada e interrompida
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);

    PacketParser parser(pcap_datalink(handle));
    dispatcher.start();
    std::cerr << "Capturando em '" << iface_ << "'... (Ctrl+C para parar)\n";

    bool ok = true;
    pcap_pkthdr* hdr = nullptr;
    const u_char* data = nullptr;

    while (!g_stop) {
        const int rc = pcap_next_ex(handle, &hdr, &data);
        if (rc == 0) continue;  // timeout sem pacote: volta a checar g_stop
        if (rc == PCAP_ERROR_BREAK) break;  // parada pedida (Ctrl+C)
        if (rc < 0) {
            std::cerr << "Erro de captura: " << pcap_geterr(handle) << "\n";
            ok = false;
            break;
        }

        PacketView view;
        view.timestampUs = static_cast<uint64_t>(hdr->ts.tv_sec) * 1000000ULL +
                           static_cast<uint64_t>(hdr->ts.tv_usec);
        view.data = data;
        view.capLen = hdr->caplen;
        view.origLen = hdr->len;

        parser.parse(view);
        dispatcher.dispatch(view);
    }

    g_handle = nullptr;
    dispatcher.finish();
    pcap_close(handle);
    return ok;
}

}  // namespace pa
