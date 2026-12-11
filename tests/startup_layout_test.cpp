#include "../src/StartupLayout.h"
#include <cstdio>
#include <fstream>
#include <iterator>
#ifdef _WIN64
using Tls = IMAGE_TLS_DIRECTORY64;
using Ptr = uint64_t;
constexpr Ptr preferred = 0x140000000;
constexpr Ptr relocated = 0x7ff700000000;
#else
using Tls = IMAGE_TLS_DIRECTORY32;
using Ptr = uint32_t;
constexpr Ptr preferred = 0x400000;
constexpr Ptr relocated = 0x17000000;
#endif
using namespace kozcrc;
template<class T> void put(Bytes& b, size_t at, const T& value) {
    std::memcpy(b.data() + at, &value, sizeof(value));
}
Bytes makeImage() {
    Bytes b(0x3000);
    IMAGE_DOS_HEADER dos{}; dos.e_magic = IMAGE_DOS_SIGNATURE; dos.e_lfanew = 0x80; put(b, 0, dos);
    FixtureNtHeaders nt{}; nt.Signature = IMAGE_NT_SIGNATURE; nt.FileHeader.Machine = fixtureMachine;
    nt.FileHeader.NumberOfSections = 1; nt.FileHeader.SizeOfOptionalHeader = sizeof(FixtureOptionalHeader);
    nt.OptionalHeader.Magic = fixturePeMagic; nt.OptionalHeader.ImageBase = preferred;
    nt.OptionalHeader.SizeOfImage = static_cast<DWORD>(b.size());
    nt.OptionalHeader.AddressOfEntryPoint = 0x1000; nt.OptionalHeader.NumberOfRvaAndSizes = 16;
    put(b, 0x80, nt);
    IMAGE_SECTION_HEADER section{}; section.VirtualAddress = 0x1000;
    section.Misc.VirtualSize = 0x1000; section.Characteristics = IMAGE_SCN_MEM_EXECUTE;
    put(b, 0x80 + sizeof(nt), section);
    return b;
}
void tlsDirectory(Bytes& b, uint32_t rva = 0x200, uint32_t size = sizeof(Tls)) {
    put(b, 0x80 + offsetof(FixtureNtHeaders, OptionalHeader) + offsetof(FixtureOptionalHeader, DataDirectory) +
        IMAGE_DIRECTORY_ENTRY_TLS * sizeof(IMAGE_DATA_DIRECTORY), IMAGE_DATA_DIRECTORY{rva, size});
}
int main(int argc, char** argv) {
    int failed = 0, count = 0;
    auto check = [&](bool ok, const char* name) { ++count; if (!ok) { ++failed; std::printf("FAIL: %s\n", name); } };
    auto image = makeImage();
    check(readFileStartupLayout(image).error.empty() && !readFileStartupLayout(image).hasTls, "no TLS");
    tlsDirectory(image);
    auto data = readFileStartupLayout(image);
    check(data.error.empty() && data.hasTls && data.callbacks.empty(), "TLS data without callback pointer");
    Tls tls{}; tls.AddressOfCallBacks = preferred + 0x300; put(image, 0x200, tls);
    check(readFileStartupLayout(image).callbacks.empty() && readFileStartupLayout(image).error.empty(), "empty callback array");
    put(image, 0x300, Ptr(preferred + 0x1100)); put(image, 0x300 + sizeof(Ptr), Ptr(preferred + 0x1200));
    auto callbacks = readFileStartupLayout(image);
    check(callbacks.error.empty() && callbacks.callbacks == std::vector<uint32_t>{0x1100, 0x1200}, "ordered callbacks");
    auto moved = image;
    tls.AddressOfCallBacks = relocated + 0x300; put(moved, 0x200, tls);
    put(moved, 0x300, Ptr(relocated + 0x1100)); put(moved, 0x300 + sizeof(Ptr), Ptr(relocated + 0x1200));
    const auto live = readStartupLayout(moved, relocated, [&](size_t rva, void* out, size_t size) {
        std::memcpy(out, moved.data() + rva, size); return true;
    });
    check(live.error.empty() && live.callbacks == callbacks.callbacks, "ASLR VA to RVA conversion");
    auto bad = image; tlsDirectory(bad, 0x200, sizeof(Tls) - 1);
    check(!readFileStartupLayout(bad).error.empty(), "short TLS directory");
    bad = image; tlsDirectory(bad, 0x2fff, sizeof(Tls));
    check(!readFileStartupLayout(bad).error.empty(), "directory beyond image");
    bad = image; tlsDirectory(bad, 0, sizeof(Tls));
    check(!readFileStartupLayout(bad).error.empty(), "nonzero size with missing directory");
    bad = image; tls.AddressOfCallBacks = preferred - 1; put(bad, 0x200, tls);
    check(!readFileStartupLayout(bad).error.empty(), "callback array VA below base");
    bad = image; tls.AddressOfCallBacks = preferred + 0x3000 - sizeof(Ptr); put(bad, 0x200, tls);
    put(bad, 0x3000 - sizeof(Ptr), Ptr(preferred + 0x1100));
    check(!readFileStartupLayout(bad).error.empty(), "missing array terminator");
    bad = image; put(bad, 0x300, Ptr(preferred + 0x3001));
    check(!readFileStartupLayout(bad).error.empty(), "external callback");
    bad = image; put(bad, 0x300, Ptr(preferred + 0x200));
    check(!readFileStartupLayout(bad).error.empty(), "non-executable callback");
    bad = image; put(bad, 0x300, Ptr(preferred + 0x1000));
    check(!readFileStartupLayout(bad).error.empty(), "entry/callback ambiguity");
    bad = image;
    for (size_t i = 0; i < 65; ++i) put(bad, 0x300 + i * sizeof(Ptr), Ptr(preferred + 0x1100));
    check(!readFileStartupLayout(bad).error.empty(), "bounded callback traversal");
    check(!readFileStartupLayout(Bytes(10)).error.empty(), "short input");
    check(!readStartupLayout(image, preferred, [](size_t, void*, size_t) {return false;}).error.empty(), "failed live read");
    for (int i = 1; i < argc; ++i) {
        std::ifstream file(argv[i], std::ios::binary);
        const Bytes raw{std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
        Bytes mapped; size_t checksum = 0;
        const bool ok = mapFixturePe(raw, mapped, checksum);
        const auto result = readFileStartupLayout(mapped);
        check(ok && result.error.empty(), argv[i]);
        std::printf("file=%s TLS=%u callbacks=%zu %s\n", argv[i], result.hasTls,
            result.callbacks.size(), result.error.c_str());
    }
    std::printf("startup layout: %d/%d passed\n", count - failed, count);
    return failed ? 1 : 0;
}
