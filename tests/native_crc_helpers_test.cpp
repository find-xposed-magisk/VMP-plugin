#include "../src/NativeCrcDiscovery.h"
#include <cassert>
#include <cstdio>

using kozcrc::ConstantStack;
static void apply(ConstantStack& stack, const char* mnemonic, const char* destination,
                  const char* source = "", bool immediate = false, duint value = 0) {
    BASIC_INSTRUCTION_INFO op{};
    if (immediate) { op.type = TYPE_VALUE; op.value.value = value; }
    stack.apply(op, 0x1000, mnemonic, destination, source);
}

int main() {
    ConstantStack stack(8);
    apply(stack, "push", "55394435", "", true, 0x55394435);
    apply(stack, "ror", "dword ptr ss:[rsp+4]", "CC", true, 0xcc);
    assert(stack.carry == 0);
    apply(stack, "ror", "dword ptr ss:[rsp+1]", "6C", true, 0x6c);
    assert(stack.carry == 1);
    apply(stack, "inc", "rax");
    assert(stack.carry == 1);
    apply(stack, "add", "rax", "r8");
    assert(stack.carry == -1);

    ConstantStack overlap(8);
    apply(overlap, "push", "80", "", true, 0x80);
    apply(overlap, "ror", "byte ptr ss:[rsp]", "8", true, 8);
    assert(overlap.carry == 1);
    apply(overlap, "mov", "byte ptr ss:[rsp]", "al");
    apply(overlap, "ror", "byte ptr ss:[rsp]", "1", true, 1);
    assert(overlap.carry == -1);

    ConstantStack alias(8);
    apply(alias, "push", "FF", "", true, 0xff);
    apply(alias, "mov", "byte ptr ds:[rax]", "0", true, 0);
    apply(alias, "ror", "byte ptr ss:[rsp]", "1", true, 1);
    assert(alias.carry == -1);
    apply(alias, "xor", "eax", "eax");
    assert(alias.carry == 0);

    ConstantStack pe32(4);
    apply(pe32, "push", "0", "", true, 0);
    apply(pe32, "mov", "dword ptr ss:[esp]", "C1AC0F86", true, 0xc1ac0f86);
    apply(pe32, "neg", "byte ptr ss:[esp+3]");
    apply(pe32, "inc", "dword ptr ss:[esp]");
    apply(pe32, "ror", "byte ptr ss:[esp+2]", "45", true, 0x45);
    assert(pe32.carry == 0);
    apply(pe32, "push", "E2381331", "", true, 0xe2381331);
    assert(pe32.carry == 0);
    apply(pe32, "lea", "esp", "ss:[esp+4]");
    apply(pe32, "ror", "byte ptr ss:[esp+2]", "1", true, 1);
    assert(pe32.carry == 1);

    ConstantStack signed32(4);
    apply(signed32, "mov", "edi", "3C9A4706", true, 0x3c9a4706);
    apply(signed32, "dec", "edi");
    apply(signed32, "movzx", "edi", "byte ptr ds:[eax]");
    assert(signed32.branchDecision("jns") == 1);
    assert(signed32.branchDecision("jo") == 0);
    apply(signed32, "inc", "edi");
    assert(signed32.branchDecision("jns") == -1);
    apply(signed32, "mov", "edi", "100", true, 0x100);
    apply(signed32, "pop", "edi");
    apply(signed32, "dec", "edi");
    assert(signed32.branchDecision("jns") == -1);

    ConstantStack unsigned32(4);
    apply(unsigned32, "push", "0", "", true, 0);
    apply(unsigned32, "push", "87089792", "", true, 0x87089792);
    apply(unsigned32, "push", "0", "", true, 0);
    apply(unsigned32, "push", "0", "", true, 0);
    apply(unsigned32, "mov", "dword ptr ss:[esp+C]", "8E2D1C25", true, 0x8e2d1c25);
    apply(unsigned32, "push", "D721F09F", "", true, 0xd721f09f);
    apply(unsigned32, "shl", "word ptr ss:[esp]", "C", true, 12);
    apply(unsigned32, "shr", "edx", "8", true, 8);
    apply(unsigned32, "shl", "byte ptr ss:[esp+D]", "E5", true, 0xe5);
    assert(unsigned32.branchDecision("ja") == 1);
    assert(unsigned32.branchDecision("jbe") == 0);

    ConstantStack unknown32(4);
    apply(unknown32, "inc", "dword ptr ss:[esp]");
    apply(unknown32, "ror", "byte ptr ss:[esp+2]", "45", true, 0x45);
    assert(unknown32.carry == -1);

    ConstantStack arithmetic(8);
    apply(arithmetic, "mov", "r10d", "7FFFFFFF", true, 0x7fffffff);
    apply(arithmetic, "add", "r10d", "1", true, 1);
    assert(arithmetic.branchDecision("jns") == 0 && arithmetic.branchDecision("jo") == 1 && arithmetic.carry == 0);
    apply(arithmetic, "sub", "r10d", "1", true, 1);
    assert(arithmetic.branchDecision("jns") == 1 && arithmetic.branchDecision("jo") == 1 && arithmetic.carry == 0);
    apply(arithmetic, "mov", "r10d", "FFFFFFFF", true, 0xffffffff);
    apply(arithmetic, "add", "r10d", "1", true, 1);
    assert(arithmetic.zero == 1 && arithmetic.carry == 1 && arithmetic.overflow == 0);
    apply(arithmetic, "sub", "r10d", "1", true, 1);
    assert(arithmetic.sign == 1 && arithmetic.carry == 1 && arithmetic.overflow == 0);
    apply(arithmetic, "movzx", "r10d", "byte ptr ds:[rbx]");
    apply(arithmetic, "add", "r10d", "1", true, 1);
    assert(arithmetic.branchDecision("jns") == -1 && arithmetic.carry == -1);

    // A constant low/high byte operation followed by a word operation can
    // determine a branch even when a later memory read overwrites the GPR.
    ConstantStack partial(4);
    apply(partial, "mov", "ebx", "7A90BD80", true, 0x7a90bd80);
    apply(partial, "sub", "bl", "bh");
    assert(partial.carry == 1 && partial.sign == 1 && partial.overflow == 0);
    apply(partial, "inc", "bx");
    assert(partial.carry == 1 && partial.branchDecision("js") == 1);
    apply(partial, "movzx", "ebx", "byte ptr ds:[edx]");
    assert(partial.branchDecision("js") == 1);
    apply(partial, "inc", "bx");
    assert(partial.sign == -1 && partial.carry == 1);

    ConstantStack narrow(4);
    apply(narrow, "mov", "eax", "12347F00", true, 0x12347f00);
    apply(narrow, "add", "ah", "1", true, 1);
    assert(narrow.sign == 1 && narrow.overflow == 1 && narrow.carry == 0);
    apply(narrow, "sub", "ah", "80", true, 0x80);
    assert(narrow.zero == 1 && narrow.carry == 0 && narrow.overflow == 0);
    apply(narrow, "sub", "ax", "1", true, 1);
    assert(narrow.sign == 1 && narrow.carry == 1);
    apply(narrow, "inc", "ax");
    assert(narrow.zero == 1 && narrow.carry == 1);
    apply(narrow, "inc", "eax");
    assert(narrow.sign == 0 && narrow.zero == 0); // upper 16 bits survived
    apply(narrow, "add", "al", "byte ptr ds:[edx]");
    assert(narrow.sign == -1 && narrow.carry == -1);

    assert(!kozcrc::preservesCrcState("mov al, 1", "eax"));
    assert(!kozcrc::preservesCrcState("xchg ebx, eax", "eax"));
    assert(!kozcrc::preservesCrcState("cdqe", "eax"));
    assert(kozcrc::preservesCrcState("mov dword ptr ds:[rdx], eax", "eax"));
    assert(kozcrc::preservesCrcState("cmp eax, ecx", "eax"));
    assert(kozcrc::preservesCrcState("bt ax, 0xBD", "eax"));
    assert(!kozcrc::preservesCrcState("btr eax, 3", "eax"));
    assert(!kozcrc::preservesCrcState("bts eax, 3", "eax"));
    assert(!kozcrc::preservesCrcState("btc eax, 3", "eax"));
    BASIC_INSTRUCTION_INFO constant{}, shift{};
    constant.type = TYPE_VALUE; constant.value.value = 0x5a8c8989;
    strcpy_s(constant.instruction, "mov ebx, 0x5A8C8989");
    shift.type = TYPE_VALUE; shift.value.value = 0x21;
    strcpy_s(shift.instruction, "sar bl, 0x21");
    assert(kozcrc::constantShiftSign(constant, shift) == 1);
    constant.value.value = 0x7f;
    assert(kozcrc::constantShiftSign(constant, shift) == 0);
    shift.value.value = 0x20;
    assert(kozcrc::constantShiftSign(constant, shift) == -1);
    shift.value.value = 8;
    assert(kozcrc::constantShiftSign(constant, shift) == -1);
    shift.value.value = 1; constant.value.value = 0x8000;
    strcpy_s(shift.instruction, "sar bh, 1");
    assert(kozcrc::constantShiftSign(constant, shift) == 1);
    strcpy_s(shift.instruction, "shr bh, 1");
    assert(kozcrc::constantShiftSign(constant, shift) == 0);
    constant.type = 0;
    assert(kozcrc::constantShiftSign(constant, shift) == -1);
    std::puts("constant stack carry, alias invalidation and register clobber checks: PASS");
    return 0;
}
