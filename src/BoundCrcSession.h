#pragma once
#include "_dbgfunctions.h"
#include "TargetGate.h"
#include "NativeCrcDiscovery.h"
#include "SessionLog.h"
#include "AllowedFiles.h"
#include <psapi.h>
#include <cstdio>

namespace kozcrc {
// Experimental disk handling additionally requires an exact owned-file identity.
// Expected checksums and register values cannot be supplied by an INI/command.
class BoundCrcSession {
    enum class Role { Observe, Result, MapEntry, MapReturn, DiskTable, UnpackWrite };
    struct Point {
        NativeCrcCandidate native;
        std::string name;
        Role role = Role::Observe;
        size_t observedLength = 0;
        duint firstEnd = 0;
        bool diskObservation = false;
    };
    std::map<duint, Point> points_;
    TargetGate* gate_ = nullptr;
    CrcLayout* layout_ = nullptr;
    Bytes* image_ = nullptr;
    duint base_ = 0;
    DWORD pid_ = 0;
    std::wstring profile_;
    bool active_ = false;
    std::vector<NativeCrcCandidate> candidates_;
    size_t verified_ = 0, corrected_ = 0, unrelated_ = 0;
    bool ownedDisk_ = false;
    Bytes raw_;
    size_t diskVerified_ = 0, diskCorrected_ = 0;
    duint mapApi_ = 0, mapOutput_ = 0;
    DWORD mapThread_ = 0;
    size_t loaderTableRva_ = 0;

    bool completePackedLayout() {
        if (!layout_->awaitingImage) return true;
        Bytes live(image_->size());
        if (!DbgMemRead(base_, live.data(), static_cast<duint>(live.size()))) return true;
        auto complete = discoverFixtureLayout(raw_, true, &live);
        if (!complete.error.empty()) return true;
        if (complete.seed != layout_->seed) return fail("Unpacked CRC tables changed their rolling key");
        for (const auto& before : layout_->tables) {
            const CrcRangeTable* after = nullptr;
            for (const auto& candidate : complete.tables) if (candidate.rva == before.rva && candidate.disk == before.disk) after = &candidate;
            if (!after || after->records.size() != before.records.size()) return fail("Unpacked layout changed an already verified CRC table");
            for (size_t i = 0; i < before.records.size(); ++i) {
                const auto& a = before.records[i]; const auto& b = after->records[i];
                if (a.start != b.start || a.length != b.length || a.expected != b.expected)
                    return fail("Unpacked layout changed a verified CRC record");
            }
        }
        const CrcRangeTable* memory = nullptr;
        for (const auto& table : complete.tables) if (!table.disk && table.rva != loaderTableRva_) memory = &table;
        if (!memory || memory->records.empty()) return fail("Unpacked image CRC table is missing");
        auto candidates = discoverNativeCandidates(live, base_, true);
        if (candidates.empty()) return fail("Unpacked native CRC code could not be validated");
        for (auto point = points_.begin(); point != points_.end();) {
            if (point->second.role != Role::UnpackWrite) { ++point; continue; }
            if (!owns(point->first, point->second) || !execute("bphwc " + hex(point->first)))
                return fail("Cannot release unpacking observation");
            point = points_.erase(point);
        }
        const auto address = base_ + memory->records.front().start;
        if (!add(address, Role::Observe, {}, memory->records.front().length)) return fail("Cannot observe the unpacked image CRC input");
        const size_t records = memory->records.size();
        *layout_ = std::move(complete); *image_ = std::move(live); candidates_ = std::move(candidates);
        kozcrc::logf("[KozCRC] Unpacked image CRC table verified: %zu records; memory observation armed.\n", records);
        return true;
    }

    static std::string hex(duint value) {
        char text[32]{}; sprintf_s(text, "%llX", static_cast<unsigned long long>(value)); return text;
    }
    static bool execute(const std::string& command) { return DbgCmdExecDirect(command.c_str()); }
    bool owns(duint address, const Point& point) const {
        BRIDGEBP bp{};
        return DbgFunctions()->GetBridgeBp(bp_hardware, address, &bp) &&
            point.name == bp.name && std::string(bp.commandText) == "kcrc_hit";
    }
    bool fail(const char* message) {
        kozcrc::logf("[KozCRC] %s. Execution paused; CRC result left unchanged.\n", message);
        DbgValSetScalar("$breakpointcondition", 1);
        return false;
    }
    bool add(duint address, Role role, const NativeCrcCandidate& native = {}, size_t length = 0, duint firstEnd = 0) {
        if (DbgGetBpxTypeAt(address) != bp_none) return false;
        const auto text = hex(address);
        const char* condition = role == Role::UnpackWrite ? ",w,1" :
            (role == Role::Observe || role == Role::DiskTable) ? ",r,1" : ",x,1";
        if (!execute("bphws " + text + condition)) return false;
        Point point{native, "KCRC_" + text, role, length, firstEnd};
        points_.emplace(address, point);
        if (!execute("SetHardwareBreakpointName " + text + "," + point.name) ||
            !execute("SetHardwareBreakpointCommand " + text + ",kcrc_hit") ||
            !execute("SetHardwareBreakpointCommandCondition " + text + ",1") ||
            !execute("SetHardwareBreakpointCondition " + text + ",0") ||
            !execute("SetHardwareBreakpointFastResume " + text + ",0") ||
            !execute("SetHardwareBreakpointSilent " + text + ",1")) {
            if (execute("bphwc " + text)) points_.erase(address);
            return false;
        }
        return true;
    }
    bool replace(duint previous, duint address, Role role, const NativeCrcCandidate& native = {}) {
        auto old = points_.find(previous);
        if (old == points_.end() || !owns(previous, old->second) || !execute("bphwc " + hex(previous))) return false;
        const duint firstEnd = previous + static_cast<duint>(old->second.observedLength);
        points_.erase(old);
        auto existing = points_.find(address);
        if (existing != points_.end()) {
            const bool matches = existing->second.role == role && role == Role::Result &&
                existing->second.native.inputRegister == native.inputRegister &&
                existing->second.native.resultRegister == native.resultRegister;
            if (matches) existing->second.firstEnd = firstEnd;
            return matches;
        }
        return add(address, role, native, 0, firstEnd);
    }
    bool isRawView(duint mapping) const {
        if (!mapping || raw_.size() < sizeof(IMAGE_DOS_HEADER)) return false;
        const HANDLE process = DbgGetProcessHandle();
        MEMORY_BASIC_INFORMATION region{};
        if (VirtualQueryEx(process, reinterpret_cast<void*>(mapping), &region, sizeof(region)) != sizeof(region) ||
            region.Type != MEM_MAPPED || region.State != MEM_COMMIT ||
            reinterpret_cast<duint>(region.AllocationBase) != mapping) return false;
        wchar_t path[32768]{};
        const DWORD count = GetMappedFileNameW(process, region.AllocationBase, path, 32768);
        IMAGE_DOS_HEADER header{};
        return count && count < 32768 && gate_->isSameMappedFile(path) &&
            DbgMemRead(mapping, &header, sizeof(header)) && std::memcmp(&header, raw_.data(), sizeof(header)) == 0;
    }
    bool findRawView(duint& mapping) const {
        mapping = 0;
        SYSTEM_INFO system{}; GetSystemInfo(&system);
        const duint limit = reinterpret_cast<duint>(system.lpMaximumApplicationAddress);
        for (duint at = 0; at < limit;) {
            MEMORY_BASIC_INFORMATION region{};
            if (VirtualQueryEx(DbgGetProcessHandle(), reinterpret_cast<void*>(at), &region, sizeof(region)) != sizeof(region)) break;
            const duint allocation = reinterpret_cast<duint>(region.AllocationBase);
            if (region.Type == MEM_MAPPED && region.State == MEM_COMMIT &&
                reinterpret_cast<duint>(region.BaseAddress) == allocation && isRawView(allocation)) {
                if (mapping && mapping != allocation) return false;
                mapping = allocation;
            }
            const duint next = reinterpret_cast<duint>(region.BaseAddress) + region.RegionSize;
            if (next <= at) break;
            at = next;
        }
        return true;
    }
    bool observeDiskInput(duint trigger, duint mapping) {
        const CrcRangeTable* disk = nullptr;
        for (const auto& table : layout_->tables) if (table.disk) disk = &table;
        if (!disk || disk->records.empty()) return fail("Verified disk table is unavailable");
        const auto& first = disk->records.front();
        if (!replace(trigger, mapping + first.start, Role::Observe)) return fail("Cannot observe the disk input");
        points_.at(mapping + first.start).observedLength = first.length;
        points_.at(mapping + first.start).diskObservation = true;
        kozcrc::log("[KozCRC] Raw-file mapping verified; observing the first serialized disk range.");
        return true;
    }
public:
    bool active() const { return active_; }
    size_t verified() const { return verified_; }
    size_t corrected() const { return corrected_; }
    size_t unrelated() const { return unrelated_; }
    size_t points() const { return points_.size(); }
    size_t diskVerified() const { return diskVerified_; }
    size_t diskCorrected() const { return diskCorrected_; }
    bool awaitingImage() const { return active_ && layout_ && layout_->awaitingImage; }

    // A loader context restore between TLS initialization and PE entry can
    // clear DR state without removing the debugger's breakpoint records.
    bool refreshHardware() {
        if (!active_ || !gate_ || !gate_->permits(profile_.c_str()) || DbgGetProcessId() != pid_)
            return fail("Cannot refresh a stale CRC session");
        for (const auto& item : points_) {
            BRIDGEBP bp{};
            if (!owns(item.first, item.second) ||
                !DbgFunctions()->GetBridgeBp(bp_hardware, item.first, &bp) || !bp.enabled)
                return fail("CRC breakpoint was changed; user settings preserved");
        }
        for (const auto& item : points_) {
            const auto address = hex(item.first);
            if (!execute("bphwd " + address) || !execute("bphwe " + address))
                return fail("Cannot restore owned CRC hardware breakpoints at PE entry");
        }
        return true;
    }

    bool disarm() {
        bool ok = true;
        for (auto it = points_.begin(); it != points_.end();) {
            if (!DbgIsDebugging() || !owns(it->first, it->second) || execute("bphwc " + hex(it->first)))
                it = points_.erase(it);
            else { ok = false; ++it; }
        }
        if (ok) active_ = false;
        return ok;
    }
    void ended() {
        points_.clear(); gate_ = nullptr; layout_ = nullptr; image_ = nullptr;
        base_ = 0; pid_ = 0; active_ = false;
        profile_.clear();
        candidates_.clear();
        ownedDisk_ = false; raw_.clear();
        mapApi_ = mapOutput_ = 0; mapThread_ = 0;
        loaderTableRva_ = 0;
    }
    bool arm(TargetGate& gate, const wchar_t* profile, CrcLayout& layout, Bytes& image,
             duint base, const std::vector<NativeCrcCandidate>& candidates) {
        if (active_ || !points_.empty() || !gate.permits(profile) || !crcBackendAvailable(profile) ||
            !layout.error.empty() || layout.tables.size() != (layout.awaitingImage ? 2u : 3u) || !base || candidates.empty()) return false;
        BPMAP hardware{};
        DbgGetBpList(bp_hardware, &hardware);
        Bytes raw;
        if (!gate.readAuthorizedFile(raw)) {
            if (hardware.bp) BridgeFree(hardware.bp);
            return false;
        }
        ownedDisk_ = gate.permits(profile) && diskBackendAvailable(profile);
        const bool occupied = hardware.count > (ownedDisk_ ? 0 : 1);
        if (hardware.bp) BridgeFree(hardware.bp);
        if (occupied) { kozcrc::log(ownedDisk_ ?
            "[KozCRC] Disk CRC handling requires four free hardware slots; existing breakpoints preserved." :
            "[KozCRC] Existing hardware breakpoints preserved. Three free slots are required for discovery."); return false; }
        const CrcRangeTable* loader = nullptr;
        const CrcRangeTable* memory = nullptr;
        for (const auto& table : layout.tables) if (!table.disk) {
            bool coversNative = false;
            for (const auto& candidate : candidates) for (const auto& record : table.records)
                if (candidate.referenceRva >= record.start && candidate.referenceRva - record.start < record.length) coversNative = true;
            if (coversNative) { if (loader) return false; loader = &table; }
            else { if (memory) return false; memory = &table; }
        }
        if (!loader || loader->records.empty() || (!layout.awaitingImage && (!memory || memory->records.empty())) ||
            (layout.awaitingImage && (memory || !ownedDisk_))) return false;
        loaderTableRva_ = loader->rva;
        gate_ = &gate; layout_ = &layout; image_ = &image; base_ = base; pid_ = DbgGetProcessId();
        profile_ = profile;
        candidates_ = candidates;
        verified_ = corrected_ = unrelated_ = 0;
        diskVerified_ = diskCorrected_ = 0;
        if (ownedDisk_) raw_ = std::move(raw);
        if (!add(base + loader->rva, Role::Observe, {}, loader->records.size() * 12) ||
            !add(base + loader->records.front().start, Role::Observe, {}, loader->records.front().length) ||
            (memory && !add(base + memory->records.front().start, Role::Observe, {}, memory->records.front().length))) {
            disarm(); return false;
        }
        if (ownedDisk_) {
#ifdef _WIN64
            const bool mapApi = !std::wcscmp(profile, L"331") || !std::wcscmp(profile, L"340") || !std::wcscmp(profile, L"350");
#else
            const bool mapApi = false;
#endif
            if (!mapApi) {
                const CrcRangeTable* disk = nullptr;
                for (const auto& table : layout.tables) if (table.disk) disk = &table;
                if (!disk || !add(base + disk->rva, Role::DiskTable)) { disarm(); return false; }
            } else {
                mapApi_ = DbgValFromString("ntdll.NtMapViewOfSection");
                if (!mapApi_ || !add(mapApi_, Role::MapEntry)) { disarm(); return false; }
            }
        }
#ifndef _WIN64
        // PE32 can finish both loader CRC helpers before unpacking. Use the
        // last unbacked code byte as a discovery trigger, never as CRC proof.
        // Full table and native-loop validation still precede result handling.
        if (layout.awaitingImage && (!layout.unpackEndRva || layout.unpackEndRva >= image.size() ||
            !add(base + layout.unpackEndRva, Role::UnpackWrite))) {
            disarm(); return false;
        }
#endif
        active_ = true;
        if (layout.awaitingImage) kozcrc::log("[KozCRC] Packed image: loader and disk observation armed; image table pending unpacking.");
        kozcrc::log(ownedDisk_ ?
            "[KozCRC] Disk CRC handler armed; mapped-file identity and raw-range checks required." :
            "[KozCRC] Own fixture discovery armed: three hardware slots. Disk CRC remains active on the pinned file.");
        return true;
    }

    bool hit() {
        const duint ip = DbgValFromString("cip");
        const duint trigger = DbgValFromString("$breakpointexceptionaddress");
        const auto point = points_.find(trigger);
        if (!active_ || !gate_ || !gate_->permits(profile_.c_str()) || DbgGetProcessId() != pid_ ||
            point == points_.end() || !owns(trigger, point->second)) return fail("Session or breakpoint ownership verification failed");
        if (point->second.role == Role::UnpackWrite) {
            return completePackedLayout();
        }
        if (point->second.role == Role::DiskTable) {
            duint mapping = 0;
            if (!findRawView(mapping)) return fail("More than one raw-file view matches the target");
            return !mapping || observeDiskInput(trigger, mapping);
        }
        if (point->second.role == Role::MapEntry) {
            duint caller = 0;
            const duint stack = DbgValFromString("csp");
            if (ip != trigger || !DbgMemRead(stack, &caller, sizeof(caller)) || !caller)
                return fail("Cannot observe the mapping call's return");
            mapOutput_ = DbgValFromString("r8"); mapThread_ = DbgGetThreadId();
            return replace(trigger, caller, Role::MapReturn) || fail("Cannot observe mapping completion");
        }
        if (point->second.role == Role::MapReturn) {
            if (DbgGetThreadId() != mapThread_) { ++unrelated_; return true; }
            duint mapping = 0;
            const bool success = static_cast<int32_t>(DbgValFromString("eax")) >= 0 && mapOutput_ &&
                DbgMemRead(mapOutput_, &mapping, sizeof(mapping)) && isRawView(mapping);
            if (!success)
                return replace(trigger, mapApi_, Role::MapEntry) || fail("Cannot restore mapping observation");
            return observeDiskInput(trigger, mapping);
        }
        if (point->second.role == Role::Observe) {
            NativeCrcCandidate native;
            bool matched = false;
            for (const auto& candidate : candidates_) if (ip >= base_) {
                const auto read = candidate.readInputs.find(static_cast<size_t>(ip - base_));
                if (read == candidate.readInputs.end()) continue;
#ifndef _WIN64
                // The same native CRC code can service unrelated VM operations.
                // A watched address alone does not identify a range-table check.
                if (candidate.lengthRegister.empty() ||
                    DbgValFromString(candidate.lengthRegister.c_str()) != point->second.observedLength ||
                    DbgValFromString(candidate.resultRegister.c_str()) != 0) continue;
#endif
                std::string input;
                for (const auto& reg : read->second) if (DbgValFromString(reg.c_str()) == trigger) {
                    if (!input.empty()) return fail("CRC observation has ambiguous live input registers");
                    input = reg;
                }
                if (input.empty()) continue;
                if (matched && (native.resultRva != candidate.resultRva || native.resultRegister != candidate.resultRegister ||
                    native.inputRegister != input)) return fail("CRC observation matched multiple native flows");
                native = candidate;
                native.inputRegister = input;
                matched = true;
            }
            if (!matched) {
                ++unrelated_;
                if (point->second.diskObservation) {
                    kozcrc::logf("[KozCRC] Disk input reached unrecognized native flow at RVA %llX.\n", static_cast<unsigned long long>(ip - base_));
                    return fail("Disk CRC native flow needs validation");
                }
                return true;
            }
            if (!replace(trigger, base_ + native.resultRva, Role::Result, native)) return fail("Cannot promote the observed CRC flow to a result breakpoint");
            kozcrc::logf("[KozCRC] Live CRC flow confirmed: result RVA %zX, input %s, state %s.\n",
                native.resultRva, native.inputRegister.c_str(), native.resultRegister.c_str());
            return true;
        }
        if (ip != trigger) return fail("CRC result breakpoint has an unexpected instruction pointer");
        if (!completePackedLayout()) return false;
        const auto& native = point->second.native;
        const duint end = DbgValFromString(native.inputRegister.c_str());
        if (point->second.firstEnd) {
            if (end != point->second.firstEnd) return fail("Observed CRC call ended outside its verified input range");
            point->second.firstEnd = 0;
        }
        bool matched = false, ambiguous = false;
        bool diskMatch = false;
        uint32_t expected = 0;
        auto offer = [&](uint32_t value) {
            if (matched && expected != value) ambiguous = true;
            expected = value; matched = true;
        };
        if (end >= base_ && end - base_ <= image_->size()) {
            const duint offset = end - base_;
            for (const auto& table : layout_->tables) {
                if (!table.disk) for (const auto& record : table.records)
                    if (static_cast<uint64_t>(record.start) + record.length == offset) offer(record.expected);
                const size_t bytes = table.records.size() * 12;
                if (table.rva + bytes == offset && table.rva <= image_->size() && bytes <= image_->size() - table.rva)
                    offer(fixtureCrc(image_->data() + table.rva, bytes));
            }
        }
        if (!matched && ownedDisk_ && end) {
            MEMORY_BASIC_INFORMATION region{};
            const HANDLE process = DbgGetProcessHandle();
            if (VirtualQueryEx(process, reinterpret_cast<void*>(end - 1), &region, sizeof(region)) == sizeof(region) &&
                region.Type == MEM_MAPPED && region.State == MEM_COMMIT) {
                const duint mapping = reinterpret_cast<duint>(region.AllocationBase);
                wchar_t path[32768]{};
                const DWORD pathLength = GetMappedFileNameW(process, region.AllocationBase, path, 32768);
                if (mapping && end >= mapping && end - mapping <= raw_.size() && pathLength &&
                    pathLength < 32768 && gate_->isSameMappedFile(path)) {
                    const duint offset = end - mapping;
                    // Accept only a raw-file view beginning at byte zero.
                    IMAGE_DOS_HEADER header{};
                    if (raw_.size() >= sizeof(header) && DbgMemRead(mapping, &header, sizeof(header)) &&
                        std::memcmp(&header, raw_.data(), sizeof(header)) == 0) {
                        for (const auto& table : layout_->tables) if (table.disk) for (const auto& record : table.records) {
                            if (static_cast<uint64_t>(record.start) + record.length != offset) continue;
                            const auto actual = static_cast<uint32_t>(DbgValFromString(native.resultRegister.c_str()));
                            // A shared helper can have unrelated callers. Its state must
                            // independently match the bytes of this pinned file range.
                            if (actual != ~fixtureCrc(raw_.data() + record.start, record.length)) continue;
                            offer(record.expected); diskMatch = true;
                        }
                    }
                }
            }
        }
        if (ambiguous) return fail("CRC input boundary matched conflicting range records");
        if (!matched) { ++unrelated_; return true; }
        const uint32_t beforeComplement = ~expected;
        const auto actual = static_cast<uint32_t>(DbgValFromString(native.resultRegister.c_str()));
        if (actual == beforeComplement) { ++verified_; if (diskMatch) ++diskVerified_; return true; }
        if (!DbgValSetScalar(native.resultRegister.c_str(), beforeComplement)) return fail("Cannot write the verified fixture CRC result");
        if (diskMatch) {
            ++diskCorrected_;
            kozcrc::logf("[KozCRC] Owned disk range corrected: result RVA=%zX, state %08X -> %08X; disk verified=%zu corrected=%zu.\n",
                native.resultRva, actual, beforeComplement, diskVerified_, diskCorrected_);
        } else if (!corrected_)
            kozcrc::logf("[KozCRC] First CRC result corrected: end RVA=%llX, result RVA=%zX, state %08X -> %08X; subsequent corrections counted only.\n",
                static_cast<unsigned long long>(end - base_), native.resultRva, actual, beforeComplement);
        ++corrected_;
        return true;
    }
};
}
