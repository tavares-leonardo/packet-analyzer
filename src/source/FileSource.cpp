#include "source/FileSource.h"

#include <pcap/pcap.h>

#include <iostream>

#include "core/PacketParser.h"

namespace pa {

bool FileSource::run(PacketDispatcher& dispatcher) {
    char errbuf[PCAP_ERRBUF_SIZE] = {};
    pcap_t* handle = pcap_open_offline(path_.c_str(), errbuf);
    if (!handle) {
        std::cerr << "Erro ao abrir '" << path_ << "': " << errbuf << "\n";
        return false;
    }

    PacketParser parser(pcap_datalink(handle));
    dispatcher.start();

    bool ok = true;
    pcap_pkthdr* hdr = nullptr;
    const u_char* data = nullptr;
    int rc;

    while ((rc = pcap_next_ex(handle, &hdr, &data)) == 1) {
        PacketView view;
        view.timestampUs = static_cast<uint64_t>(hdr->ts.tv_sec) * 1000000ULL +
                           static_cast<uint64_t>(hdr->ts.tv_usec);
        view.data = data;
        view.capLen = hdr->caplen;
        view.origLen = hdr->len;

        parser.parse(view);
        dispatcher.dispatch(view);
    }

    if (rc == PCAP_ERROR) {
        std::cerr << "Erro de leitura: " << pcap_geterr(handle) << "\n";
        ok = false;
    }  // rc == PCAP_ERROR_BREAK (-2) significa fim normal do arquivo

    dispatcher.finish();
    pcap_close(handle);
    return ok;
}

}  // namespace pa
