#pragma once
#include "_dbgfunctions.h"
#include "TargetGate.h"
#include "NativeCrcDiscovery.h"
#include "SessionLog.h"
#include <cstdio>

namespace kozcrc {
// This session can only be constructed from the compiled allowlist's own fixture.
// It never accepts a path, expected checksum or register value from an INI/command.
class BoundCrcSession {
    enum class Role { Observe, Result };
    struct Point {
        NativeCrcCandidate native;
        std::string name;
        Role role = Role::Observe;
        size_t observedLength = 0;
        duint firstEnd = 0;
    };
    std::map<duint, Point> points_;
    TargetGate* gate_ = nullptr;
    const CrcLayout* layout_ = nullptr;
    const Bytes* image_ = nullptr;
    duint base_ = 0;
    DWORD pid_ = 0;
    std::wstring profile_;
    bool active_ = false;
    std::vector<NativeCrcCandidate> candidates_;
    size_t verified_ = 0, corrected_ = 0, unrelated_ = 0;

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
        if (!execute("bphws " + text + (role == Role::Observe ? ",r,1" : ",x,1"))) return false;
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
public:
    bool active() const { return active_; }
    size_t verified() const { return verified_; }
    size_t corrected() const { return corrected_; }
    size_t unrelated() const { return unrelated_; }
    size_t points() const { return points_.size(); }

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
    }
    bool arm(TargetGate& gate, const wchar_t* profile, const CrcLayout& layout, const Bytes& image,
             duint base, const std::vector<NativeCrcCandidate>& candidates) {
        if (active_ || !points_.empty() || !gate.permits(profile) || !crcBackendAvailable(profile) ||
            !layout.error.empty() || layout.tables.size() != 3 || !base || candidates.empty()) return false;
        BPMAP hardware{};
        DbgGetBpList(bp_hardware, &hardware);
        const bool occupied = hardware.count > 1;
        if (hardware.bp) BridgeFree(hardware.bp);
        if (occupied) { kozcrc::log("[KozCRC] Existing hardware breakpoints preserved. Three free slots are required for discovery."); return false; }
        const CrcRangeTable* loader = nullptr;
        const CrcRangeTable* memory = nullptr;
        for (const auto& table : layout.tables) if (!table.disk) {
            bool coversNative = false;
            for (const auto& candidate : candidates) for (const auto& record : table.records)
                if (candidate.referenceRva >= record.start && candidate.referenceRva - record.start < record.length) coversNative = true;
            if (coversNative) { if (loader) return false; loader = &table; }
            else { if (memory) return false; memory = &table; }
        }
        if (!loader || !memory || loader->records.empty() || memory->records.empty()) return false;
        gate_ = &gate; layout_ = &layout; image_ = &image; base_ = base; pid_ = DbgGetProcessId();
        profile_ = profile;
        candidates_ = candidates;
        verified_ = corrected_ = unrelated_ = 0;
        if (!add(base + loader->rva, Role::Observe, {}, loader->records.size() * 12) ||
            !add(base + loader->records.front().start, Role::Observe, {}, loader->records.front().length) ||
            !add(base + memory->records.front().start, Role::Observe, {}, memory->records.front().length)) {
            disarm(); return false;
        }
        active_ = true;
        kozcrc::log("[KozCRC] Own fixture discovery armed: three hardware slots. Disk CRC remains active on the pinned file.");
        return true;
    }

    bool hit() {
        const duint ip = DbgValFromString("cip");
        const duint trigger = DbgValFromString("$breakpointexceptionaddress");
        const auto point = points_.find(trigger);
        if (!active_ || !gate_ || !gate_->permits(profile_.c_str()) || DbgGetProcessId() != pid_ ||
            point == points_.end() || !owns(trigger, point->second)) return fail("Session or breakpoint ownership verification failed");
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
            if (!matched) { ++unrelated_; return true; }
            if (!replace(trigger, base_ + native.resultRva, Role::Result, native)) return fail("Cannot promote the observed CRC flow to a result breakpoint");
            kozcrc::logf("[KozCRC] Live CRC flow confirmed: result RVA %zX, input %s, state %s.\n",
                native.resultRva, native.inputRegister.c_str(), native.resultRegister.c_str());
            return true;
        }
        if (ip != trigger) return fail("CRC result breakpoint has an unexpected instruction pointer");
        const auto& native = point->second.native;
        const duint end = DbgValFromString(native.inputRegister.c_str());
        if (point->second.firstEnd) {
            if (end != point->second.firstEnd) return fail("Observed CRC call ended outside its verified input range");
            point->second.firstEnd = 0;
        }
        bool matched = false, ambiguous = false;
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
        if (ambiguous) return fail("CRC input boundary matched conflicting range records");
        if (!matched) { ++unrelated_; return true; }
        const uint32_t beforeComplement = ~expected;
        const auto actual = static_cast<uint32_t>(DbgValFromString(native.resultRegister.c_str()));
        if (actual == beforeComplement) { ++verified_; return true; }
        if (!DbgValSetScalar(native.resultRegister.c_str(), beforeComplement)) return fail("Cannot write the verified fixture CRC result");
        if (!corrected_)
            kozcrc::logf("[KozCRC] First CRC result corrected: end RVA=%llX, result RVA=%zX, state %08X -> %08X; subsequent corrections counted only.\n",
                static_cast<unsigned long long>(end - base_), native.resultRva, actual, beforeComplement);
        ++corrected_;
        return true;
    }
};
}
