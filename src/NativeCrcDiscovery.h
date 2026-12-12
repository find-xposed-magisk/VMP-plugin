#pragma once
#include "_plugins.h"
#include "CrcLayout.h"
#include <map>
#include <set>
#include <cctype>
#include <cstdlib>

namespace kozcrc {
struct NativeCrcCandidate {
    size_t tableRva = 0, referenceRva = 0, complementRva = 0;
    size_t resultRva = 0;
    uint32_t mask = 0;
    std::string resultRegister;
    std::string inputRegister;
    std::string lengthRegister;
    std::set<size_t> instructions;
    std::map<size_t, std::set<std::string>> readInputs;
};

inline bool isDwordRegister(const std::string& reg) {
    static const char* names[] = {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp",
        "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"};
    for (const char* name : names) if (reg == name) return true;
    return false;
}

inline std::string registerFamily(const std::string& reg) {
    static const std::array<std::array<const char*, 5>, 8> names{{
        {{"rax","eax","ax","al","ah"}}, {{"rbx","ebx","bx","bl","bh"}},
        {{"rcx","ecx","cx","cl","ch"}}, {{"rdx","edx","dx","dl","dh"}},
        {{"rsi","esi","si","sil",""}}, {{"rdi","edi","di","dil",""}},
        {{"rbp","ebp","bp","bpl",""}}, {{"rsp","esp","sp","spl",""}}
    }};
    for (const auto& family : names) for (const auto* name : family)
        if (*name && reg == name) return family[0];
    for (unsigned i = 8; i < 16; ++i) {
        const auto name = "r" + std::to_string(i);
        if (reg == name || reg == name + "d" || reg == name + "w" || reg == name + "b") return name;
    }
    return {};
}

inline bool preservesCrcState(const std::string& text, const std::string& state) {
    const auto separator = text.find(' ');
    const auto mnemonic = text.substr(0, separator);
    if (mnemonic == "cmp" || mnemonic == "test" || mnemonic == "bt" || mnemonic == "nop" ||
        mnemonic == "clc" || mnemonic == "stc" || mnemonic == "cmc") return true;
    static const std::set<std::string> explicitWrites{"mov","movzx","movsx","movsxd","lea","add","sub","xor","or","and",
        "inc","dec","neg","not","shl","shr","sar","rol","ror","rcl","rcr","adc","sbb","xchg","bswap","push","pop"};
    if (!explicitWrites.count(mnemonic) && mnemonic.find("set") != 0 && mnemonic.find("cmov") != 0) return false;
    if (separator == std::string::npos) return false;
    const auto operands = text.substr(separator + 1);
    const auto comma = operands.find(',');
    const auto family = registerFamily(state);
    if (mnemonic == "push") return family != "rsp";
    if (registerFamily(operands.substr(0, comma)) == family) return false;
    if (mnemonic == "pop" && family == "rsp") return false;
    if (mnemonic == "xchg" && comma != std::string::npos) {
        auto other = operands.substr(comma + 1);
        while (!other.empty() && other.front() == ' ') other.erase(other.begin());
        if (registerFamily(other) == family) return false;
    }
    return true;
}

inline std::string trimOperand(std::string text) {
    const auto first = text.find_first_not_of(' ');
    if (first == std::string::npos) return {};
    const auto last = text.find_last_not_of(' ');
    return text.substr(first, last - first + 1);
}

// Sign produced by an adjacent MOV r32,imm / SAR-or-SHR alias,imm pair.
// Unknown values, zero counts and oversized shifts are deliberately rejected.
inline int constantShiftSign(const BASIC_INSTRUCTION_INFO& assignment, const BASIC_INSTRUCTION_INFO& shift) {
    const std::string set(assignment.instruction), op(shift.instruction);
    const auto setComma = set.find(','), opComma = op.find(',');
    if (set.find("mov ") != 0 || setComma == std::string::npos || opComma == std::string::npos ||
        (op.find("sar ") != 0 && op.find("shr ") != 0) ||
        !(assignment.type & TYPE_VALUE) || !(shift.type & TYPE_VALUE)) return -1;
    const auto whole = trimOperand(set.substr(4, setComma - 4));
    const auto part = trimOperand(op.substr(4, opComma - 4));
    if (!isDwordRegister(whole) || registerFamily(part) != registerFamily(whole)) return -1;
    unsigned bits = 0, offset = 0;
    if (part == whole) bits = 32;
    else if (part.size() == 2 && part[1] == 'h') { bits = 8; offset = 8; }
    else if ((part.size() == 2 && part[1] == 'l') || part == "sil" || part == "dil" || part == "bpl" || part == "spl") bits = 8;
    else if (part == "ax" || part == "bx" || part == "cx" || part == "dx" || part == "si" || part == "di" || part == "bp" || part == "sp") bits = 16;
    if (!bits) return -1;
    const unsigned count = static_cast<unsigned>(shift.value.value & 31);
    if (!count || count >= bits) return -1;
    if (op.find("shr ") == 0) return 0;
    return static_cast<int>((assignment.value.value >> (offset + bits - 1)) & 1);
}

// Track constant stack bytes and immediate GPR values only. Unknown writes
// invalidate their values; unmodeled flag producers cannot prove a branch.
class ConstantStack {
    std::map<int64_t, uint8_t> bytes_;
    std::map<std::string, uint32_t> registers_;
    int64_t sp_ = 0;
    bool valid_ = true;
    unsigned pointerBytes_;
    std::string stackRegister_;
    static unsigned registerBits(const std::string& reg) {
        if (isDwordRegister(reg)) return 32;
        if (registerFamily(reg).empty()) return 0;
        if (reg == "ax" || reg == "bx" || reg == "cx" || reg == "dx" ||
            reg == "si" || reg == "di" || reg == "bp" || reg == "sp" || reg.back() == 'w') return 16;
        if (reg.back() == 'l' || reg.back() == 'h' || reg.back() == 'b') return 8;
        return 0;
    }
    static unsigned registerShift(const std::string& reg) {
        return reg == "ah" || reg == "bh" || reg == "ch" || reg == "dh" ? 8 : 0;
    }
    bool displacement(const std::string& operand, int64_t& offset) const {
        const auto begin = operand.find("[" + stackRegister_), end = operand.find(']');
        if (begin == std::string::npos || end == std::string::npos || end < begin + 4) return false;
        const auto tail = operand.substr(begin + 4, end - begin - 4);
        if (tail.empty()) { offset = 0; return true; }
        if (tail[0] != '+' && tail[0] != '-') return false;
        char* stop = nullptr;
        const auto magnitude = std::strtoull(tail.c_str() + 1, &stop, 16);
        if (!stop || stop == tail.c_str() + 1 || *stop || magnitude > 0x10000) return false;
        offset = tail[0] == '-' ? -static_cast<int64_t>(magnitude) : static_cast<int64_t>(magnitude);
        return true;
    }
    static unsigned width(const std::string& operand) {
        if (operand.find("qword ptr") != std::string::npos) return 8;
        if (operand.find("dword ptr") != std::string::npos) return 4;
        if (operand.find("word ptr") != std::string::npos) return 2;
        if (operand.find("byte ptr") != std::string::npos) return 1;
        return 0;
    }
    void write(int64_t offset, unsigned size, uint64_t value, bool known) {
        for (unsigned i = 0; i < size; ++i)
            if (known) bytes_[offset + i] = static_cast<uint8_t>(value >> (8 * i));
            else bytes_.erase(offset + i);
    }
    void unaryFlags(const std::string& mnemonic, uint64_t original, uint64_t value, unsigned bits) {
        const uint64_t mask = bits == 64 ? ~uint64_t{0} : (uint64_t{1} << bits) - 1;
        const auto signBit = uint64_t{1} << (bits - 1);
        value &= mask;
        zero = value == 0; sign = (value & signBit) != 0;
        overflow = mnemonic == "inc" ? original == signBit - 1 : original == signBit;
        if (mnemonic == "neg") carry = original != 0;
    }
public:
    explicit ConstantStack(unsigned pointerBytes = sizeof(duint)) :
        pointerBytes_(pointerBytes), stackRegister_(pointerBytes == 4 ? "esp" : "rsp") {}
    int carry = -1;
    int zero = -1, sign = -1, overflow = -1;
    int branchDecision(const std::string& mnemonic) const {
        if (mnemonic == "jb" || mnemonic == "jc" || mnemonic == "jnae") return carry;
        if (mnemonic == "jnb" || mnemonic == "jnc" || mnemonic == "jae") return carry < 0 ? -1 : !carry;
        if (mnemonic == "js") return sign;
        if (mnemonic == "jns") return sign < 0 ? -1 : !sign;
        if (mnemonic == "jo") return overflow;
        if (mnemonic == "jno") return overflow < 0 ? -1 : !overflow;
        if (mnemonic == "ja" || mnemonic == "jnbe") return carry < 0 || zero < 0 ? -1 : !carry && !zero;
        if (mnemonic == "jbe" || mnemonic == "jna") return carry < 0 || zero < 0 ? -1 : carry || zero;
        return -1;
    }
    void apply(const BASIC_INSTRUCTION_INFO& op, duint next, const std::string& mnemonic,
               const std::string& destination, const std::string& source) {
        const bool immediate = (op.type & TYPE_VALUE) != 0;
        int64_t offset = 0;
        if (op.call) { sp_ -= pointerBytes_; write(sp_, pointerBytes_, next, true); return; }
        if (op.branch) return;
        if (mnemonic == "push") { sp_ -= pointerBytes_; write(sp_, pointerBytes_, op.value.value, immediate); return; }
        if (mnemonic == "pop") {
            sp_ += pointerBytes_; registers_.erase(registerFamily(destination));
            if (registerFamily(destination) == "rsp") valid_ = false;
            if (destination.find('[') != std::string::npos) bytes_.clear();
            return;
        }
        if (mnemonic == "lea" && destination == stackRegister_) {
            if (displacement(source, offset)) sp_ += offset;
            else valid_ = false;
            return;
        }
        const auto family = registerFamily(destination);
        const auto old = registers_.find(family);
        const unsigned partBits = registerBits(destination), shift = registerShift(destination);
        if (partBits && old != registers_.end()) {
            const uint32_t mask = static_cast<uint32_t>((uint64_t{1} << partBits) - 1);
            const uint32_t left = (old->second >> shift) & mask;
            auto storePart = [&](uint32_t value) {
                old->second = (old->second & ~(mask << shift)) | ((value & mask) << shift);
            };
            uint32_t right = 0;
            const auto sourceValue = registers_.find(registerFamily(source));
            const bool knownRight = source.find('[') == std::string::npos &&
                ((immediate && registerFamily(source).empty()) ||
                 (registerBits(source) == partBits && sourceValue != registers_.end()));
            if (knownRight) right = immediate && registerFamily(source).empty() ?
                static_cast<uint32_t>(op.value.value) & mask : (sourceValue->second >> registerShift(source)) & mask;
            if ((mnemonic == "add" || mnemonic == "sub") && knownRight) {
                const uint32_t value = (mnemonic == "add" ? left + right : left - right) & mask;
                storePart(value);
                carry = mnemonic == "add" ? static_cast<uint64_t>(left) + right > mask : left < right;
                zero = value == 0; sign = static_cast<int>(value >> (partBits - 1));
                overflow = static_cast<int>(((mnemonic == "add" ? ~(left ^ right) : left ^ right) & (left ^ value)) >> (partBits - 1)) & 1;
                return;
            }
            if (mnemonic == "inc" || mnemonic == "dec" || mnemonic == "neg") {
                const uint32_t value = mnemonic == "inc" ? left + 1 : mnemonic == "dec" ? left - 1 : uint32_t{0} - left;
                storePart(value); unaryFlags(mnemonic, left, value, partBits); return;
            }
        }
        if (isDwordRegister(destination) && mnemonic == "mov" && immediate && source.find('[') == std::string::npos && registerFamily(source).empty())
            registers_[family] = static_cast<uint32_t>(op.value.value);
        else if (!family.empty() && mnemonic != "cmp" && mnemonic != "test" && mnemonic != "bt") registers_.erase(family);
        if (mnemonic == "xchg") {
            registers_.erase(registerFamily(source));
            if (source.find('[') != std::string::npos) bytes_.clear();
        }
        if (registerFamily(destination) == "rsp") valid_ = false;
        const unsigned size = width(destination);
        const bool stackDestination = size && displacement(destination, offset);
        bool carryProduced = false;
        if (stackDestination && valid_) {
            offset += sp_;
            if (mnemonic == "mov") write(offset, size, op.value.value, immediate);
            else if (((mnemonic == "ror" || mnemonic == "rol" || mnemonic == "shl" || mnemonic == "shr") && immediate) ||
                mnemonic == "inc" || mnemonic == "dec" || mnemonic == "neg") {
                uint64_t value = 0; bool known = true;
                for (unsigned i = 0; i < size; ++i) {
                    const auto byte = bytes_.find(offset + i);
                    if (byte == bytes_.end()) { known = false; break; }
                    value |= static_cast<uint64_t>(byte->second) << (8 * i);
                }
                const unsigned bits = size * 8;
                if (mnemonic == "inc" || mnemonic == "dec" || mnemonic == "neg") {
                    if (known) {
                        const auto original = value;
                        value = mnemonic == "inc" ? value + 1 : mnemonic == "dec" ? value - 1 : uint64_t{0} - value;
                        write(offset, size, value, true);
                        unaryFlags(mnemonic, original, value, bits);
                    } else {
                        zero = sign = overflow = -1;
                        if (mnemonic == "neg") carry = -1;
                    }
                    return;
                }
                const auto maskedCount = static_cast<unsigned>(op.value.value & (bits == 64 ? 63 : 31));
                if (mnemonic == "shl" || mnemonic == "shr") {
                    if (!maskedCount) return;
                    if (!known || maskedCount >= bits) {
                        write(offset, size, 0, false); carry = zero = sign = overflow = -1; return;
                    }
                    const uint64_t mask = bits == 64 ? ~uint64_t{0} : (uint64_t{1} << bits) - 1;
                    const uint64_t original = value;
                    carry = static_cast<int>((value >> (mnemonic == "shl" ? bits - maskedCount : maskedCount - 1)) & 1);
                    value = mnemonic == "shl" ? (value << maskedCount) & mask : value >> maskedCount;
                    zero = value == 0; sign = static_cast<int>(value >> (bits - 1));
                    overflow = maskedCount == 1 ? (mnemonic == "shl" ? sign ^ carry : static_cast<int>(original >> (bits - 1))) : -1;
                    write(offset, size, value, true); return;
                }
                const auto count = maskedCount % bits;
                if (known && maskedCount) {
                    const uint64_t mask = bits == 64 ? ~uint64_t{0} : (uint64_t{1} << bits) - 1;
                    if (count) value = mnemonic == "ror" ? ((value >> count) | (value << (bits - count))) & mask :
                        ((value << count) | (value >> (bits - count))) & mask;
                    carry = static_cast<int>(mnemonic == "ror" ? value >> (bits - 1) : value & 1);
                    overflow = maskedCount == 1 ? (mnemonic == "ror" ? static_cast<int>((value >> (bits - 1)) ^ (value >> (bits - 2))) & 1 : static_cast<int>(value >> (bits - 1)) ^ carry) : -1;
                    write(offset, size, value, true); carryProduced = true;
                } else if (!known) write(offset, size, 0, false);
                else return;
            } else if (mnemonic != "cmp" && mnemonic != "test") write(offset, size, 0, false);
        } else if (destination.find('[') != std::string::npos && mnemonic != "cmp" && mnemonic != "test") {
            // A non-relative memory write may alias the constant stack bytes.
            bytes_.clear();
        }
        if (carryProduced) return;
        const bool preservesFlags = mnemonic == "mov" || mnemonic == "movzx" || mnemonic == "movsx" || mnemonic == "movsxd" ||
            mnemonic == "lea" || mnemonic == "not" || mnemonic == "xchg" || mnemonic == "bswap" || mnemonic == "nop" ||
            mnemonic.find("set") == 0 || mnemonic.find("cmov") == 0;
        if (!preservesFlags) zero = sign = overflow = -1;
        if (mnemonic == "xor" || mnemonic == "and" || mnemonic == "or" || mnemonic == "test") carry = 0;
        else if (mnemonic != "mov" && mnemonic != "movzx" && mnemonic != "movsx" && mnemonic != "movsxd" &&
            mnemonic != "lea" && mnemonic != "not" && mnemonic != "inc" && mnemonic != "dec" &&
            mnemonic != "xchg" && mnemonic != "bswap" && mnemonic != "nop" &&
            mnemonic.find("set") != 0 && mnemonic.find("cmov") != 0) carry = -1;
    }
};

// Recognize the complete byte-wise CRC recurrence before entering an opaque
// post-loop tail. Every lookup entry and the file identity are checked elsewhere.
// Conditional transfers require proven constant flags or identical destinations. Indirect
// transfers and conditional choices that depend on input bytes are rejected.
inline bool discoverCrcLoop(duint base, size_t codeStart, size_t codeEnd, NativeCrcCandidate& candidate) {
    struct Node { size_t rva; BASIC_INSTRUCTION_INFO op; std::string mnemonic, destination, source; };
    std::vector<Node> nodes;
    std::set<size_t> seen;
    ConstantStack constants;
    size_t at = candidate.referenceRva, loopStart = 0, exit = 0;
    for (size_t budget = 0; budget < 256; ++budget) {
        if (at < codeStart || at >= codeEnd || !seen.insert(at).second) return false;
        BASIC_INSTRUCTION_INFO op{}; DbgDisasmFastAt(base + at, &op);
        if (op.size <= 0 || static_cast<size_t>(op.size) > codeEnd - at) return false;
        const std::string text(op.instruction);
        const auto space = text.find(' '), comma = text.find(',');
        Node node{at, op, text.substr(0, space), {}, {}};
        if (space != std::string::npos) {
            node.destination = trimOperand(text.substr(space + 1, comma == std::string::npos ? comma : comma - space - 1));
            if (comma != std::string::npos) node.source = trimOperand(text.substr(comma + 1));
        }
        nodes.push_back(node);
        constants.apply(op, base + at + op.size, node.mnemonic, node.destination, node.source);
        if (op.branch || op.call) {
            if (op.addr < base || op.addr - base < codeStart || op.addr - base >= codeEnd) return false;
            const auto target = static_cast<size_t>(op.addr - base);
            if (op.call || node.mnemonic == "jmp") { at = target; continue; }
            if (target == at + op.size) { at = target; continue; }
            const int decision = constants.branchDecision(node.mnemonic);
            if (decision >= 0) {
                at = decision ? target : at + op.size;
                continue;
            }
            if ((node.mnemonic != "jne" && node.mnemonic != "jnz") || !seen.count(target)) return false;
            loopStart = target; exit = at + op.size; break;
        }
        if (node.mnemonic.find("ret") == 0 || node.mnemonic.find("int") == 0) return false;
        at += op.size;
    }
    if (!exit || nodes.empty()) return false;
    const auto tableRegister = registerFamily(nodes.front().destination);
    if (nodes.front().mnemonic != "lea" || tableRegister.empty()) return false;
    size_t first = 0;
    while (first < nodes.size() && nodes[first].rva != loopStart) ++first;
    size_t read = nodes.size();
    for (size_t i = first; i + 1 < nodes.size(); ++i) {
        const auto& n = nodes[i];
        if ((n.mnemonic == "mov" || n.mnemonic == "movzx") && n.source.find("byte ptr") != std::string::npos) {
            if (read != nodes.size() || registerFamily(n.destination).empty()) return false;
            read = i;
        }
    }
    if (read == nodes.size()) return false;
    const auto indexFamily = registerFamily(nodes[read].destination);
    std::string state, indexDword;
    size_t indexXor = 0, indexMask = 0, lookup = 0, shift = 0, mix = 0, unmask = 0;
    for (size_t i = read + 1; i + 1 < nodes.size(); ++i) {
        const auto& n = nodes[i];
        if (n.mnemonic == "xor" && isDwordRegister(n.destination) && registerFamily(n.destination) == indexFamily &&
            isDwordRegister(n.source) && n.source != n.destination && !indexXor) {
            indexXor = i; indexDword = n.destination; state = n.source;
        }
        if (!indexXor) continue;
        const bool immediate = (n.op.type & TYPE_VALUE) != 0;
        if (n.mnemonic == "and" && n.destination == indexDword && immediate && n.op.value.value == 0xff) indexMask = i;
        if (n.mnemonic == "mov" && n.destination == indexDword &&
            n.source.find("[" + tableRegister + "+" + indexFamily + "*4]") != std::string::npos) lookup = i;
        if (n.mnemonic == "shr" && n.destination == state && immediate && n.op.value.value == 8) shift = i;
        if (n.mnemonic == "xor" && n.destination == state && n.source == indexDword) mix = i;
        if (n.mnemonic == "xor" && n.destination == state && immediate &&
            static_cast<uint32_t>(n.op.value.value) == candidate.mask) unmask = i;
    }
    if (!(read < indexXor && indexXor < indexMask && indexMask < lookup && lookup < mix && shift > read &&
        shift < mix && mix < unmask)) return false;
    for (size_t i = read; i + 1 < nodes.size(); ++i) {
        const auto& n = nodes[i];
        if (n.op.branch || n.op.call) continue;
        if (i != shift && i != mix && i != unmask && !preservesCrcState(n.op.instruction, state)) return false;
        if (!preservesCrcState(n.op.instruction, tableRegister)) return false;
    }
    const auto& source = nodes[read].source;
    const auto begin = source.find('['), end = source.find(']');
    if (begin == std::string::npos || end == std::string::npos || end <= begin) return false;
    const auto pointer = source.substr(begin + 1, end - begin - 1);
    std::set<std::string> inputs;
    for (size_t i = 0; i < pointer.size();) {
        if (!std::isalpha(static_cast<unsigned char>(pointer[i]))) { ++i; continue; }
        const auto start = i;
        while (i < pointer.size() && std::isalnum(static_cast<unsigned char>(pointer[i]))) ++i;
        const auto token = pointer.substr(start, i - start);
        if (registerFamily(token) == token) inputs.insert(token);
    }
    if (inputs.empty()) return false;
    candidate.resultRva = exit; candidate.resultRegister = state;
    candidate.readInputs[nodes[read].rva + nodes[read].op.size] = inputs;
    if (inputs.size() == 1) candidate.inputRegister = *inputs.begin();
    for (const auto& n : nodes) candidate.instructions.insert(n.rva);
    return true;
}

#ifndef _WIN64
// PE32 lookup references lie inside the loop rather than at its entry. Start
// from a byte read found in that graph, prove one complete recurrence and its
// return to the same read. Constant stack branches use 32-bit push/call widths.
inline bool discoverX32CrcLoop(duint base, size_t codeStart, size_t codeEnd,
                              size_t loopStart, NativeCrcCandidate& candidate) {
    struct Node { size_t rva; BASIC_INSTRUCTION_INFO op; std::string mnemonic, destination, source; };
    std::vector<Node> nodes;
    std::set<size_t> seen;
    ConstantStack constants(4);
    size_t at = loopStart, exit = 0, condition = 0;
    for (size_t budget = 0; budget < 256; ++budget) {
        if (at == loopStart && !nodes.empty()) break;
        if (at < codeStart || at >= codeEnd || !seen.insert(at).second) return false;
        BASIC_INSTRUCTION_INFO op{}; DbgDisasmFastAt(base + at, &op);
        if (op.size <= 0 || static_cast<size_t>(op.size) > codeEnd - at) return false;
        const std::string text(op.instruction);
        const auto space = text.find(' '), comma = text.find(',');
        Node node{at, op, text.substr(0, space), {}, {}};
        if (space != std::string::npos) {
            node.destination = trimOperand(text.substr(space + 1, comma == std::string::npos ? comma : comma - space - 1));
            if (comma != std::string::npos) node.source = trimOperand(text.substr(comma + 1));
        }
        nodes.push_back(node);
        constants.apply(op, base + at + op.size, node.mnemonic, node.destination, node.source);
        if (op.branch || op.call) {
            if (op.addr < base || op.addr - base < codeStart || op.addr - base >= codeEnd) return false;
            const size_t target = static_cast<size_t>(op.addr - base);
            if (op.call || node.mnemonic == "jmp") { at = target; continue; }
            if (target == at + op.size) { at = target; continue; }
            const int decision = constants.branchDecision(node.mnemonic);
            if (decision >= 0) {
                at = decision ? target : at + op.size;
                continue;
            }
            if ((node.mnemonic == "js" || node.mnemonic == "jns") && nodes.size() >= 3) {
                const auto& set = nodes[nodes.size() - 3];
                const auto& shift = nodes[nodes.size() - 2];
                const int sign = set.rva + set.op.size == shift.rva && shift.rva + shift.op.size == at ?
                    constantShiftSign(set.op, shift.op) : -1;
                if (sign >= 0) {
                    at = (node.mnemonic == "js" ? sign != 0 : sign == 0) ? target : at + op.size;
                    continue;
                }
            }
            if ((node.mnemonic != "jnz" && node.mnemonic != "jne") || exit) return false;
            condition = nodes.size() - 1; exit = at + op.size; at = target; continue;
        }
        if (node.mnemonic.find("ret") == 0 || node.mnemonic.find("int") == 0) return false;
        at += op.size;
    }
    if (at != loopStart || !exit || nodes.empty()) return false;
    size_t readIndex = nodes.size();
    for (size_t i = 0; i < nodes.size(); ++i) {
        if ((nodes[i].mnemonic == "mov" || nodes[i].mnemonic == "movzx") && nodes[i].source.find("byte ptr") != std::string::npos) {
            if (readIndex != nodes.size()) return false;
            readIndex = i;
        }
    }
    if (readIndex == nodes.size()) return false;
    const auto& read = nodes[readIndex];
    if ((read.mnemonic != "mov" && read.mnemonic != "movzx") || read.source.find("byte ptr") == std::string::npos ||
        !isDwordRegister(read.destination)) return false;
    const auto index = read.destination;
    std::string state;
    size_t indexXor = 0, indexMask = 0, lookup = 0, shift = 0, mix = 0, unmask = 0;
    for (size_t i = readIndex + 1; i < nodes.size(); ++i) {
        const auto& n = nodes[i];
        if (n.mnemonic == "xor" && n.destination == index && isDwordRegister(n.source) && n.source != index && !indexXor) {
            indexXor = i; state = n.source;
        }
        if (!indexXor) continue;
        const bool immediate = (n.op.type & TYPE_VALUE) != 0;
        if (n.mnemonic == "and" && n.destination == index && immediate && n.op.value.value == 0xff) indexMask = i;
        if (n.rva == candidate.referenceRva && n.mnemonic == "mov" && n.destination == index) lookup = i;
        if (n.mnemonic == "shr" && n.destination == state && immediate && n.op.value.value == 8) shift = i;
        if (n.mnemonic == "xor" && n.destination == state && n.source == index) mix = i;
        if (n.mnemonic == "xor" && n.destination == state && immediate && static_cast<uint32_t>(n.op.value.value) == candidate.mask) unmask = i;
    }
    if (!(indexXor && indexXor < indexMask && indexMask < lookup && lookup < mix && shift && shift < mix &&
        mix < unmask && unmask < condition)) return false;
    for (size_t i = 0; i < nodes.size(); ++i) {
        const auto& n = nodes[i];
        if (n.op.branch || n.op.call) continue;
        if (i != shift && i != mix && i != unmask && !preservesCrcState(n.op.instruction, state)) return false;
    }
    std::set<std::string> inputs;
    const auto begin = read.source.find('['), end = read.source.find(']');
    if (begin == std::string::npos || end == std::string::npos || end <= begin) return false;
    const auto pointer = read.source.substr(begin + 1, end - begin - 1);
    for (size_t i = 0; i < pointer.size();) {
        if (!std::isalpha(static_cast<unsigned char>(pointer[i]))) { ++i; continue; }
        const auto start = i;
        while (i < pointer.size() && std::isalnum(static_cast<unsigned char>(pointer[i]))) ++i;
        const auto token = pointer.substr(start, i - start);
        if (isDwordRegister(token)) inputs.insert(token);
    }
    if (inputs.empty()) return false;
    std::string counter;
    for (size_t i = condition; i-- > 0;) {
        const auto& n = nodes[i];
        if (n.mnemonic == "dec" && isDwordRegister(n.destination)) { counter = n.destination; break; }
        if (n.mnemonic != "push" && n.mnemonic != "pop" && n.mnemonic != "lea" && n.mnemonic != "mov" &&
            n.mnemonic != "not" && n.mnemonic != "movzx" && n.mnemonic != "movsx" && n.mnemonic != "xchg" && n.mnemonic != "bswap" &&
            !n.op.call && n.mnemonic != "jmp") return false;
    }
    if (counter.empty() || counter == state || counter == index) return false;
    candidate.resultRva = exit; candidate.resultRegister = state;
    candidate.lengthRegister = counter;
    candidate.readInputs.clear(); candidate.readInputs[read.rva + read.op.size] = inputs;
    candidate.instructions = std::move(seen);
    if (inputs.size() == 1) candidate.inputRegister = *inputs.begin();
    return true;
}
#endif

// Read-only candidate discovery. Reachability is checked through direct native
// branches; indirect exits, ambiguous result registers and oversized graphs are
// not accepted as evidence of a CRC result location.
inline std::vector<NativeCrcCandidate> discoverNativeCandidates(const Bytes& image, duint base, bool relocatedImage = false) {
#ifdef _WIN64
    (void)relocatedImage;
#endif
    IMAGE_DOS_HEADER dos{};
    if (image.size() < sizeof(dos)) return {};
    std::memcpy(&dos, image.data(), sizeof(dos));
    if (dos.e_lfanew < 0 || static_cast<size_t>(dos.e_lfanew) + sizeof(FixtureNtHeaders) > image.size()) return {};
    FixtureNtHeaders nt{};
    std::memcpy(&nt, image.data() + dos.e_lfanew, sizeof(nt));
    const size_t sections = static_cast<size_t>(dos.e_lfanew) + offsetof(FixtureNtHeaders, OptionalHeader) + nt.FileHeader.SizeOfOptionalHeader;
    size_t codeStart = 0, codeEnd = 0;
    for (size_t i = 0; i < nt.FileHeader.NumberOfSections; ++i) {
        IMAGE_SECTION_HEADER section{};
        const auto offset = sections + i * sizeof(section);
        if (offset > image.size() || sizeof(section) > image.size() - offset) return {};
        std::memcpy(&section, image.data() + offset, sizeof(section));
        const size_t begin = section.VirtualAddress;
        const size_t length = std::max(section.Misc.VirtualSize, section.SizeOfRawData);
        if (begin <= nt.OptionalHeader.AddressOfEntryPoint && nt.OptionalHeader.AddressOfEntryPoint - begin < length &&
            (section.Characteristics & IMAGE_SCN_MEM_EXECUTE) && begin <= image.size() && length <= image.size() - begin) {
            codeStart = begin; codeEnd = begin + length;
        }
    }
    if (codeEnd <= codeStart) return {};
    std::array<uint32_t, 256> canonical{};
    for (uint32_t i = 0; i < 256; ++i) {
        auto x = i;
        for (int bit = 0; bit < 8; ++bit) x = (x >> 1) ^ ((x & 1) ? 0xedb88320u : 0u);
        canonical[i] = x;
    }
    std::map<size_t, uint32_t> tables;
    for (size_t i = 0; i + 1024 <= image.size(); ++i) {
        const uint32_t mask = read32(image, i);
        if ((read32(image, i + 4) ^ mask) != canonical[1]) continue;
        bool match = true;
        for (size_t j = 2; j < canonical.size(); ++j)
            if ((read32(image, i + 4 * j) ^ mask) != canonical[j]) { match = false; break; }
        if (match) tables.emplace(i, mask);
    }
    std::vector<NativeCrcCandidate> found;
    for (size_t i = codeStart; i + 7 <= codeEnd; ++i) {
#ifdef _WIN64
        if ((image[i] & 0xf8) != 0x48 || image[i + 1] != 0x8d || (image[i + 2] & 0xc7) != 5) continue;
        int32_t displacement = 0;
        std::memcpy(&displacement, image.data() + i + 3, 4);
        const int64_t destination = static_cast<int64_t>(i) + 7 + displacement;
#else
        // PE32 uses a relocated absolute lookup operand: MOV r32,[index*4+VA].
        // Raw-mapped operands use the preferred base; a runtime snapshot uses
        // the loaded base after relocations. Validate the live instruction too.
        if (image[i] != 0x8b || (image[i + 1] & 0xc7) != 4 ||
            (image[i + 2] & 0xc7) != 0x85 || ((image[i + 2] >> 3) & 7) == 4) continue;
        const duint lookupBase = relocatedImage ? base : nt.OptionalHeader.ImageBase;
        const int64_t destination = static_cast<int64_t>(read32(image, i + 3)) - lookupBase;
#endif
        if (destination < 0) continue;
        auto table = tables.find(static_cast<size_t>(destination));
        if (table == tables.end()) continue;
        BASIC_INSTRUCTION_INFO entry{};
        DbgDisasmFastAt(base + i, &entry);
#ifdef _WIN64
        if (entry.size != 7 || std::string(entry.instruction).find("lea ") != 0) continue;
#else
        if (entry.size != 7 || std::string(entry.instruction).find("mov ") != 0) continue;
#endif
        NativeCrcCandidate candidate;
        candidate.tableRva = table->first; candidate.mask = table->second; candidate.referenceRva = i;
        auto loop = candidate;
        if (discoverCrcLoop(base, codeStart, codeEnd, loop)) {
            found.push_back(std::move(loop)); continue;
        }
        struct Visit { size_t address, previous, beforePrevious; };
        constexpr size_t absent = static_cast<size_t>(-1);
        std::vector<Visit> queue{{i, absent, absent}};
        std::map<size_t, std::string> complements;
        std::map<size_t, BASIC_INSTRUCTION_INFO> graph;
        std::map<size_t, size_t> provenNext;
        std::map<size_t, std::pair<size_t, size_t>> proofPredecessors;
        std::set<size_t> byteReads;
        std::set<std::string> inputs;
        bool invalid = false, foundMask = candidate.mask == 0;
        while (!queue.empty() && candidate.instructions.size() < 512) {
            const Visit visit = queue.back(); queue.pop_back();
            const size_t address = visit.address;
            if (address < codeStart || address >= codeEnd) { invalid = true; continue; }
            const auto proof = proofPredecessors.find(address);
            if (proof != proofPredecessors.end() && proof->second != std::make_pair(visit.beforePrevious, visit.previous)) {
                invalid = true; continue;
            }
            if (!candidate.instructions.insert(address).second) continue;
            auto enqueue = [&](size_t next) { queue.push_back({next, address, visit.previous}); };
            BASIC_INSTRUCTION_INFO instruction{};
            DbgDisasmFastAt(base + address, &instruction);
            if (instruction.size <= 0 || static_cast<size_t>(instruction.size) > image.size() - address) { invalid = true; continue; }
            const std::string text(instruction.instruction);
            graph.emplace(address, instruction);
            const auto operandSeparator = text.find(',');
            const auto byteOperand = text.find("byte ptr");
            if ((text.find("movzx ") == 0 || text.find("movsx ") == 0 || text.find("mov ") == 0) &&
                operandSeparator != std::string::npos && byteOperand != std::string::npos && byteOperand > operandSeparator) {
                byteReads.insert(address);
                const auto begin = text.find('['), end = text.find(']');
                if (begin != std::string::npos && end != std::string::npos && end > begin) {
                    const auto pointer = text.substr(begin + 1, end - begin - 1);
#ifdef _WIN64
                    static const char* gprs[] = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"};
#else
                    static const char* gprs[] = {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"};
#endif
                    for (const auto* reg : gprs) {
                        const std::string name(reg);
                        const auto at = pointer.find(name);
                        if (at == std::string::npos ||
                            (at && std::isalnum(static_cast<unsigned char>(pointer[at - 1]))) ||
                            (at + name.size() < pointer.size() && std::isalnum(static_cast<unsigned char>(pointer[at + name.size()])))) continue;
                        inputs.insert(name);
                        candidate.readInputs[address + instruction.size].insert(name);
                    }
                }
            }
            if ((instruction.type & TYPE_VALUE) && static_cast<uint32_t>(instruction.value.value) == candidate.mask) foundMask = true;
            if (text.find("not ") == 0 && isDwordRegister(text.substr(4))) {
                complements.emplace(address, text.substr(4)); continue;
            }
            if (text.find("ret") == 0 || text.find("int") == 0) { invalid = true; continue; }
            // A direct CALL transfers to its target just like JMP until RET.
            // Do not invent a fall-through edge; any RET before the CRC result
            // still rejects this graph. Stack-based indirect transfers reject too.
            if (instruction.call) {
                if (instruction.addr < base || instruction.addr - base >= image.size()) { invalid = true; continue; }
                enqueue(static_cast<size_t>(instruction.addr - base));
                continue;
            }
            if (instruction.branch) {
                if (instruction.addr < base || instruction.addr - base >= image.size()) { invalid = true; continue; }
                const bool ifSign = text.find("js ") == 0, ifNoSign = text.find("jns ") == 0;
                const auto before = graph.find(visit.beforePrevious), previous = graph.find(visit.previous);
                if ((ifSign || ifNoSign) && before != graph.end() && previous != graph.end() &&
                    before->first + before->second.size == previous->first && previous->first + previous->second.size == address) {
                    const int sign = constantShiftSign(before->second, previous->second);
                    if (sign >= 0) {
                        const size_t next = (ifSign ? sign != 0 : sign == 0) ? static_cast<size_t>(instruction.addr - base) : address + instruction.size;
                        provenNext.emplace(address, next);
                        proofPredecessors.emplace(address, std::make_pair(visit.beforePrevious, visit.previous));
                        enqueue(next); continue;
                    }
                }
                enqueue(static_cast<size_t>(instruction.addr - base));
                if (text.find("jmp ") == 0) continue;
            }
            enqueue(address + static_cast<size_t>(instruction.size));
        }
#ifndef _WIN64
        bool recurrence = false;
        std::set<size_t> starts = byteReads;
        for (const auto& node : graph) {
            const std::string text(node.second.instruction);
            if ((text.find("jnz ") == 0 || text.find("jne ") == 0) && node.second.addr >= base)
                starts.insert(static_cast<size_t>(node.second.addr - base));
        }
        for (const auto read : starts) {
            auto proven = candidate;
            if (discoverX32CrcLoop(base, codeStart, codeEnd, read, proven)) {
                found.push_back(std::move(proven)); recurrence = true; break;
            }
        }
        if (recurrence) continue;
#endif
        if (invalid || !queue.empty() || !foundMask || complements.size() != 1 || inputs.empty()) continue;
        candidate.complementRva = complements.begin()->first;
        candidate.resultRva = candidate.complementRva;
        candidate.resultRegister = complements.begin()->second;
        if (inputs.size() == 1) candidate.inputRegister = *inputs.begin();

        // Observe the loop's exit before unrelated tail instructions can reuse
        // the input pointer. The path to NOT must be direct and must not write
        // the CRC state. The opposite edge must lead back to a byte read.
        auto reachesRead = [&](size_t start) {
            std::vector<size_t> todo{start}; std::set<size_t> seen;
            while (!todo.empty()) {
                const auto at = todo.back(); todo.pop_back();
                if (!seen.insert(at).second || at == candidate.complementRva) continue;
                if (byteReads.count(at)) return true;
                const auto node = graph.find(at); if (node == graph.end()) continue;
                const auto& op = node->second; const std::string text(op.instruction);
                const auto proven = provenNext.find(at);
                if (proven != provenNext.end()) { todo.push_back(proven->second); continue; }
                if (op.branch || op.call) {
                    if (op.addr >= base) todo.push_back(static_cast<size_t>(op.addr - base));
                    if (op.call || text.find("jmp ") == 0) continue;
                }
                todo.push_back(at + op.size);
            }
            return false;
        };
        auto tailPreserves = [&](size_t start) {
            std::set<size_t> seen;
            while (start != candidate.complementRva && seen.insert(start).second) {
                const auto node = graph.find(start); if (node == graph.end()) return false;
                const auto& op = node->second; const std::string text(op.instruction);
                if (byteReads.count(start)) return false;
                const auto proven = provenNext.find(start);
                if (proven != provenNext.end()) { start = proven->second; continue; }
                if (op.branch || op.call) {
                    if ((!op.call && text.find("jmp ") != 0) || op.addr < base) return false;
                    start = static_cast<size_t>(op.addr - base); continue;
                }
                if (!preservesCrcState(text, candidate.resultRegister)) return false;
                start += op.size;
            }
            return start == candidate.complementRva;
        };
        std::set<size_t> exits;
        for (const auto& node : graph) {
            const auto& op = node.second; const std::string text(op.instruction);
            if (!op.branch || op.call || text.find("jmp ") == 0 || op.addr < base || provenNext.count(node.first)) continue;
            const size_t target = static_cast<size_t>(op.addr - base), fall = node.first + op.size;
            if (tailPreserves(fall) && reachesRead(target)) exits.insert(fall);
            if (tailPreserves(target) && reachesRead(fall)) exits.insert(target);
        }
        if (exits.size() > 1) continue;
        if (!exits.empty()) candidate.resultRva = *exits.begin();
        found.push_back(std::move(candidate));
    }
    return found;
}
}
