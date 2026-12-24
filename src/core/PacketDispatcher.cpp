#include "core/PacketDispatcher.h"

#include <exception>
#include <iostream>

namespace pa {

namespace {
template <typename Fn>
void guarded(IPacketAnalyzer& a, const char* where, Fn&& fn) {
    try {
        fn(a);
    } catch (const std::exception& e) {
        std::cerr << "[" << a.name() << "] erro em " << where << ": "
                  << e.what() << "\n";
    } catch (...) {
        std::cerr << "[" << a.name() << "] erro desconhecido em " << where
                  << "\n";
    }
}
}  // namespace

void PacketDispatcher::add(std::unique_ptr<IPacketAnalyzer> analyzer) {
    analyzers_.push_back(std::move(analyzer));
}

void PacketDispatcher::start() {
    for (auto& a : analyzers_)
        guarded(*a, "onStart", [](IPacketAnalyzer& x) { x.onStart(); });
}

void PacketDispatcher::dispatch(const PacketView& pkt) {
    for (auto& a : analyzers_)
        guarded(*a, "onPacket", [&](IPacketAnalyzer& x) { x.onPacket(pkt); });
}

void PacketDispatcher::finish() {
    for (auto& a : analyzers_)
        guarded(*a, "onFinish", [](IPacketAnalyzer& x) { x.onFinish(); });
}

}  // namespace pa
