#include "i18n.hpp"
#include "disasm.hpp"

#include "process.hpp"
#include "script.hpp"
#include "types.hpp"
#include "watcher.hpp"

#include <algorithm>
#include <cstdio>
#include <map>

#ifdef CM_HAVE_CAPSTONE
#include <capstone/capstone.h>
#endif

namespace cm {

#ifdef CM_HAVE_CAPSTONE

namespace {
struct Handle {
    csh h = 0;
    bool ok = false;
    explicit Handle(bool is64)
    {
        ok = cs_open(CS_ARCH_X86, is64 ? CS_MODE_64 : CS_MODE_32, &h) == CS_ERR_OK;
        if (ok) cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
    }
    ~Handle()
    {
        if (ok) cs_close(&h);
    }
};
} // namespace

bool disassemblerAvailable() { return true; }

std::vector<Instruction> disassemble(const uint8_t* data, size_t len, uint64_t address, bool is64, size_t maxCount)
{
    std::vector<Instruction> out;
    thread_local Handle h64(true), h32(false);
    Handle& h = is64 ? h64 : h32;
    if (!h.ok) return out;
    cs_insn* insn = cs_malloc(h.h);
    const uint8_t* code = data;
    size_t size = len;
    uint64_t addr = address;
    while (out.size() < maxCount && size > 0) {
        if (!cs_disasm_iter(h.h, &code, &size, &addr, insn)) {
            // Octet non décodable : affiché comme "db".
            Instruction bad;
            bad.address = addr;
            bad.bytes = {*code};
            bad.mnemonic = "db";
            bad.operands = toHex(code, 1);
            out.push_back(bad);
            ++code;
            --size;
            ++addr;
            continue;
        }
        Instruction i;
        i.address = insn->address;
        i.bytes.assign(insn->bytes, insn->bytes + insn->size);
        i.mnemonic = insn->mnemonic;
        i.operands = insn->op_str;
        if (insn->detail) {
            const auto& x = insn->detail->x86;
            i.dispOffset = x.encoding.disp_offset;
            i.dispSize = x.encoding.disp_size;
            i.immOffset = x.encoding.imm_offset;
            i.immSize = x.encoding.imm_size;
            for (uint8_t g = 0; g < insn->detail->groups_count; ++g) {
                auto grp = insn->detail->groups[g];
                if (grp == CS_GRP_BRANCH_RELATIVE) i.relativeBranch = true;
                if (grp == CS_GRP_JUMP) i.isJump = true;
                if (grp == CS_GRP_CALL) i.isCall = true;
                if (grp == CS_GRP_RET) i.isRet = true;
            }
            auto family = [&](unsigned reg) -> uint8_t {
                if (reg == X86_REG_INVALID) return kNoReg;
                int f = registerFamily(cs_reg_name(h.h, reg));
                return f < 0 ? kNoReg : static_cast<uint8_t>(f);
            };
            // Capstone ne range pas loop / loope / loopne parmi les sauts : ce sont pourtant des sauts conditionnels.
            if (insn->id == X86_INS_LOOP || insn->id == X86_INS_LOOPE || insn->id == X86_INS_LOOPNE) i.isJump = true;
            i.conditional = i.isJump && insn->id != X86_INS_JMP && insn->id != X86_INS_LJMP;
            for (uint8_t k = 0; k < x.op_count; ++k) {
                const auto& op = x.operands[k];
                if (op.type == X86_OP_IMM && (i.isJump || i.isCall) && i.relativeBranch)
                    i.target = static_cast<uint64_t>(op.imm) & (is64 ? ~0ull : 0xFFFFFFFFull);
                else if (op.type == X86_OP_IMM && !i.imm) {
                    i.imm = op.imm;
                    i.immOperandSize = op.size;
                }
                if (op.type == X86_OP_MEM && !i.mem2.present) {
                    MemOperand& m = i.mem.present ? i.mem2 : i.mem;
                    m.present = true;
                    m.base = family(op.mem.base);
                    m.index = family(op.mem.index);
                    m.scale = static_cast<uint8_t>(op.mem.scale);
                    m.disp = op.mem.disp;
                    m.size = op.size;
                    m.segment = op.mem.segment == X86_REG_FS || op.mem.segment == X86_REG_GS;
                    m.gs = op.mem.segment == X86_REG_GS;
                    m.write = (op.access & CS_AC_WRITE) != 0;
                    // lea ne lit pas la mémoire : l'adresse calculée reste utile, la taille non.
                    if (insn->id == X86_INS_LEA) m.size = 0;
                }
            }
        }
        out.push_back(std::move(i));
    }
    cs_free(insn, 1);
    return out;
}

RegAccess registerAccess(const uint8_t* data, size_t len, uint64_t address, bool is64)
{
    RegAccess out;
    thread_local Handle h64(true), h32(false);
    Handle& h = is64 ? h64 : h32;
    if (!h.ok || len == 0) return out;
    cs_insn* insn = cs_malloc(h.h);
    const uint8_t* code = data;
    size_t size = len;
    uint64_t addr = address;
    if (cs_disasm_iter(h.h, &code, &size, &addr, insn)) {
        cs_regs read, written;
        uint8_t nRead = 0, nWritten = 0;
        if (cs_regs_access(h.h, insn, read, &nRead, written, &nWritten) == CS_ERR_OK) {
            auto bit = [&](uint16_t reg) -> uint64_t {
                if (reg == X86_REG_EFLAGS) return kAccessFlags;
                const char* text = reg == X86_REG_INVALID ? nullptr : cs_reg_name(h.h, reg);
                if (!text) return 0;
                const std::string_view name = text;
                if (const int f = registerFamily(name); f >= 0 && f < 16) return 1ull << f;
                if (name.size() >= 4 && (name[0] == 'x' || name[0] == 'y' || name[0] == 'z') && name.substr(1, 2) == "mm") {
                    const int n = std::atoi(std::string(name.substr(3)).c_str());
                    if (n >= 0 && n < 16) return 1ull << (32 + n);
                }
                return 0;
            };
            // Écriture partielle : registre de 8 ou 16 bits (le reste de la famille garde son ancienne valeur).
            auto isPartial = [&](uint16_t reg) {
                const char* text = cs_reg_name(h.h, reg);
                const std::string_view name = text ? text : "";
                if (name.empty() || reg == X86_REG_EFLAGS || name.find("mm") != std::string_view::npos) return false;
                if (name[0] == 'e') return false;
                if (name[0] == 'r') return name.back() == 'w' || name.back() == 'b' || name.back() == 'l';
                return true;
            };
            for (uint8_t i = 0; i < nRead; ++i) out.read |= bit(read[i]);
            for (uint8_t i = 0; i < nWritten; ++i) {
                out.written |= bit(written[i]);
                if (isPartial(written[i])) out.partial |= bit(written[i]);
            }
            const cs_x86& x = insn->detail->x86;
            out.pointerMove = insn->id == X86_INS_MOV && x.op_count == 2 && x.operands[0].type == X86_OP_REG &&
                              x.operands[0].size == (is64 ? 8 : 4) && (out.written & 0xFFFF);
            uint64_t data = 0, address = 0;
            for (uint8_t i = 0; i < x.op_count; ++i) {
                const cs_x86_op& op = x.operands[i];
                if (op.type == X86_OP_REG && (op.access & CS_AC_READ)) data |= bit(static_cast<uint16_t>(op.reg));
                if (op.type != X86_OP_MEM) continue;
                if (insn->id != X86_INS_LEA && insn->id != X86_INS_NOP) {
                    out.memRead = out.memRead || (op.access & CS_AC_READ);
                    out.memWritten = out.memWritten || (op.access & CS_AC_WRITE);
                    address |= bit(static_cast<uint16_t>(op.mem.base)) | bit(static_cast<uint16_t>(op.mem.index));
                }
            }
            out.addressing = address & ~data & out.read;
            if ((insn->id == X86_INS_XOR || insn->id == X86_INS_SUB || insn->id == X86_INS_PXOR || insn->id == X86_INS_XORPS ||
                 insn->id == X86_INS_XORPD) &&
                x.op_count == 2 && x.operands[0].type == X86_OP_REG && x.operands[1].type == X86_OP_REG &&
                x.operands[0].reg == x.operands[1].reg)
                out.clears = true;
        }
    }
    cs_free(insn, 1);
    return out;
}

FastInsn decodeFast(const uint8_t* data, size_t len, bool is64)
{
    FastInsn fi;
    thread_local Handle h64(true), h32(false);
    Handle& h = is64 ? h64 : h32;
    if (!h.ok || len == 0) return fi;
    // Un cs_insn réutilisé par thread : pas d'allocation par appel.
    thread_local cs_insn* insn64 = h64.ok ? cs_malloc(h64.h) : nullptr;
    thread_local cs_insn* insn32 = h32.ok ? cs_malloc(h32.h) : nullptr;
    cs_insn* insn = is64 ? insn64 : insn32;
    if (!insn) return fi;
    const uint8_t* code = data;
    size_t size = len;
    uint64_t addr = 0;
    if (!cs_disasm_iter(h.h, &code, &size, &addr, insn)) return fi; // indécodable : length reste 0
    fi.length = static_cast<uint8_t>(insn->size);
    // Nature d'après les groupes (détail activé) et l'identifiant.
    if (insn->detail) {
        for (uint8_t i = 0; i < insn->detail->groups_count; ++i) {
            const uint8_t g = insn->detail->groups[i];
            if (g == CS_GRP_JUMP || g == CS_GRP_CALL || g == CS_GRP_RET || g == CS_GRP_INT || g == CS_GRP_IRET)
                fi.controlFlow = true;
        }
    }
    switch (insn->id) {
    case X86_INS_RET:
    case X86_INS_RETF:
    case X86_INS_RETFQ:
        fi.ret = true;
        fi.controlFlow = true;
        break;
    case X86_INS_SYSCALL:
    case X86_INS_SYSENTER:
        fi.syscall = true;
        fi.controlFlow = true;
        break;
    default:
        break;
    }
    return fi;
}

#else

bool disassemblerAvailable() { return false; }
RegAccess registerAccess(const uint8_t*, size_t, uint64_t, bool) { return {}; }
FastInsn decodeFast(const uint8_t*, size_t, bool) { return {}; }
std::vector<Instruction> disassemble(const uint8_t* data, size_t len, uint64_t address, bool, size_t maxCount)
{
    std::vector<Instruction> out;
    for (size_t i = 0; i < len && out.size() < maxCount; ++i) {
        Instruction ins;
        ins.address = address + i;
        ins.bytes = {data[i]};
        ins.mnemonic = "db";
        ins.operands = toHex(data + i, 1);
        out.push_back(ins);
    }
    return out;
}

#endif

int registerFamily(std::string_view n)
{
    static const char* const names[8][5] = {{"rax", "eax", "ax", "al", "ah"},  {"rbx", "ebx", "bx", "bl", "bh"},
                                            {"rcx", "ecx", "cx", "cl", "ch"},  {"rdx", "edx", "dx", "dl", "dh"},
                                            {"rsi", "esi", "si", "sil", ""},   {"rdi", "edi", "di", "dil", ""},
                                            {"rbp", "ebp", "bp", "bpl", ""},   {"rsp", "esp", "sp", "spl", ""}};
    for (int f = 0; f < 8; ++f)
        for (const char* name : names[f])
            if (*name && n == name) return f;
    if (n == "rip" || n == "eip") return kRegRip;
    if (n.size() >= 2 && n[0] == 'r' && n[1] >= '0' && n[1] <= '9') {
        size_t k = 1;
        int num = 0;
        while (k < n.size() && n[k] >= '0' && n[k] <= '9') num = num * 10 + (n[k++] - '0');
        std::string_view suf = n.substr(k);
        if (num >= 8 && num <= 15 && (suf.empty() || suf == "d" || suf == "w" || suf == "b" || suf == "l")) return num;
    }
    return -1;
}

uint64_t registerValue(const CpuRegisters& r, uint8_t family)
{
    const uint64_t v[] = {r.rax, r.rbx, r.rcx, r.rdx, r.rsi, r.rdi, r.rbp, r.rsp, r.r8,
                          r.r9,  r.r10, r.r11, r.r12, r.r13, r.r14, r.r15, r.rip};
    return family < 17 ? v[family] : 0;
}

std::optional<uint64_t> effectiveAddress(const Instruction& ins, const CpuRegisters& regs, bool is64)
{
    return effectiveAddress(ins, ins.mem, regs, is64);
}

std::optional<uint64_t> effectiveAddress(const Instruction& ins, const MemOperand& m, const CpuRegisters& regs, bool is64)
{
    if (!m.present) return std::nullopt;
    uint64_t a = static_cast<uint64_t>(m.disp);
    // fs: / gs: (zone des threads, canari de pile fs:[0x28]) : base du segment, si le système la donne.
    if (m.segment) {
        const uint64_t segBase = m.gs ? regs.gsBase : regs.fsBase;
        if (!segBase) return std::nullopt;
        a += segBase;
    }
    if (m.base == kRegRip) a += ins.end();
    else if (m.base != kNoReg) a += registerValue(regs, m.base);
    if (m.index != kNoReg) a += registerValue(regs, m.index) * m.scale;
    return is64 ? a : (a & 0xFFFFFFFFull);
}

std::optional<std::string> immediateAscii(const Instruction& ins)
{
    if (!ins.imm) return std::nullopt;
    const uint64_t v = static_cast<uint64_t>(*ins.imm);
    std::string text;
    int n = 0;
    for (; n < 8; ++n) {
        const auto c = static_cast<uint8_t>(v >> (8 * n));
        if (c < 0x20 || c > 0x7E) break;
        text += static_cast<char>(c);
    }
    if (n >= 4 && (n == 8 || (v >> (8 * n)) == 0)) return text;
    return std::nullopt;
}

std::optional<bool> branchTaken(const Instruction& ins, const CpuRegisters& regs, bool is64)
{
    if (!ins.conditional) return std::nullopt;
    const std::string_view m = ins.mnemonic;
    const uint64_t f = regs.rflags;
    const bool cf = f & 0x1, pf = f & 0x4, zf = f & 0x40, sf = f & 0x80, of = f & 0x800;
    // Compteur : rcx, ecx ou cx selon la mnémonique (jrcxz / jecxz / jcxz) ou le mode (loop).
    if (m == "jrcxz") return regs.rcx == 0;
    if (m == "jecxz") return (regs.rcx & 0xFFFFFFFFull) == 0;
    if (m == "jcxz") return (regs.rcx & 0xFFFFull) == 0;
    if (m.rfind("loop", 0) == 0) {
        const uint64_t mask = is64 ? ~0ull : 0xFFFFFFFFull;
        const bool counting = ((regs.rcx - 1) & mask) != 0; // loop décrémente avant de tester
        if (m == "loop") return counting;
        if (m == "loope" || m == "loopz") return counting && zf;
        if (m == "loopne" || m == "loopnz") return counting && !zf;
        return std::nullopt;
    }
    if (m.empty() || m[0] != 'j') return std::nullopt;
    std::string_view c = m.substr(1);
    bool negate = false;
    // jne, jnz, jnc… : négation de la condition, sauf les formes qui ont un sens propre (jnae = jb…).
    static const std::pair<std::string_view, std::string_view> aliases[] = {
        {"z", "e"},   {"nae", "b"}, {"c", "b"},   {"nb", "ae"}, {"nc", "ae"}, {"na", "be"}, {"nbe", "a"},
        {"pe", "p"},  {"po", "np"}, {"nge", "l"}, {"nl", "ge"}, {"ng", "le"}, {"nle", "g"}, {"nz", "ne"},
    };
    for (auto& [from, to] : aliases)
        if (c == from) {
            c = to;
            break;
        }
    if (c == "ne" || c == "no" || c == "ns" || c == "np") {
        negate = true;
        c = c.substr(1);
    }
    bool r;
    if (c == "e") r = zf;
    else if (c == "o") r = of;
    else if (c == "s") r = sf;
    else if (c == "p") r = pf;
    else if (c == "b") r = cf;
    else if (c == "ae") r = !cf;
    else if (c == "be") r = cf || zf;
    else if (c == "a") r = !cf && !zf;
    else if (c == "l") r = sf != of;
    else if (c == "ge") r = sf == of;
    else if (c == "le") r = zf || sf != of;
    else if (c == "g") r = !zf && sf == of;
    else return std::nullopt;
    return negate ? !r : r;
}

namespace {
// "module"+décalage pour une adresse d'un module (résistant à l'ASLR), sinon l'adresse brute.
std::string addressExpression(const Process& proc, uint64_t a)
{
    if (auto m = proc.moduleAt(a)) return "\"" + m->name + "\"+" + hexAddress(a - m->base);
    return hexAddress(a);
}
} // namespace

std::string register64Name(std::string_view name)
{
    static const char* names[] = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
                                  "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15"};
    const int f = registerFamily(name);
    return f >= 0 && f < 16 ? names[f] : "";
}

namespace {
std::string moduleOffsetName(const Process& proc, uint64_t address)
{
    std::string off = hexAddress(proc.moduleAt(address) ? address - proc.moduleAt(address)->base : address);
    off.erase(0, std::min(off.find_first_not_of('0'), off.size() - 1));
    return off;
}
} // namespace

std::optional<std::vector<uint8_t>> jumpPatchBytes(const Instruction& ins, JumpPatch kind, std::string* error, uint64_t to)
{
    auto fail = [&](const char* e) -> std::optional<std::vector<uint8_t>> {
        if (error) *error = T(e);
        return std::nullopt;
    };
    const auto& b = ins.bytes;
    if (kind == JumpPatch::Redirect) {
        if (!ins.relativeBranch || ins.isCall || !ins.target) return fail("Ce n'est pas un saut relatif.");
        const int64_t rel = static_cast<int64_t>(to) - static_cast<int64_t>(ins.address + b.size());
        std::vector<uint8_t> out = b;
        if (b.size() == 2 && ((b[0] & 0xF0) == 0x70 || b[0] == 0xEB)) {
            if (rel < INT8_MIN || rel > INT8_MAX) return fail("Destination hors de portée d'un saut court (±127 octets).");
            out[1] = static_cast<uint8_t>(static_cast<int8_t>(rel));
            return out;
        }
        size_t at = 0;
        if (b.size() == 6 && b[0] == 0x0F && (b[1] & 0xF0) == 0x80) at = 2;
        else if (b.size() == 5 && b[0] == 0xE9) at = 1;
        else return fail("Forme de saut non prise en charge (jcxz, loop ou préfixe).");
        if (rel < INT32_MIN || rel > INT32_MAX) return fail("Destination hors de portée.");
        const auto r = static_cast<uint32_t>(static_cast<int32_t>(rel));
        for (int i = 0; i < 4; ++i) out[at + i] = static_cast<uint8_t>(r >> (8 * i));
        return out;
    }
    if (!ins.conditional || !ins.relativeBranch || !ins.target) return fail("Ce n'est pas un saut conditionnel.");
    if (kind == JumpPatch::Never) return std::vector<uint8_t>(b.size(), 0x90);
    if (b.size() == 2 && (b[0] & 0xF0) == 0x70) {
        if (kind == JumpPatch::Invert) return std::vector<uint8_t>{static_cast<uint8_t>(b[0] ^ 1), b[1]};
        return std::vector<uint8_t>{0xEB, b[1]};
    }
    if (b.size() == 6 && b[0] == 0x0F && (b[1] & 0xF0) == 0x80) {
        if (kind == JumpPatch::Invert) return std::vector<uint8_t>{0x0F, static_cast<uint8_t>(b[1] ^ 1), b[2], b[3], b[4], b[5]};
        // jmp rel32 (5 octets) au même endroit : même destination, puis un NOP.
        const int64_t rel = static_cast<int64_t>(*ins.target) - static_cast<int64_t>(ins.address + 5);
        if (rel < INT32_MIN || rel > INT32_MAX) return fail("Destination hors de portée.");
        const auto r = static_cast<uint32_t>(static_cast<int32_t>(rel));
        return std::vector<uint8_t>{0xE9, static_cast<uint8_t>(r), static_cast<uint8_t>(r >> 8), static_cast<uint8_t>(r >> 16),
                                    static_cast<uint8_t>(r >> 24), 0x90};
    }
    return fail("Forme de saut non prise en charge (jcxz, loop ou préfixe).");
}

static std::vector<Instruction> originalCode(const Process& proc, uint64_t address, size_t count, const std::vector<uint8_t>* original);

std::optional<std::string> replaceScript(const Process& proc, uint64_t address, const std::vector<uint8_t>& bytes,
                                         const std::string& comment, std::string* error, const std::vector<uint8_t>* original)
{
    const auto code = originalCode(proc, address, 1, original);
    const std::optional<Instruction> ins = code.empty() ? std::nullopt : std::optional<Instruction>(code.front());
    if (!ins || ins->mnemonic == "db") {
        if (error) *error = T("Code illisible ou invalide à cette adresse.");
        return std::nullopt;
    }
    std::vector<uint8_t> orig(bytes.size());
    if (original && original->size() >= bytes.size()) {
        std::copy_n(original->begin(), bytes.size(), orig.begin());
    } else if (!proc.readExact(address, orig.data(), orig.size())) {
        if (error) *error = T("Code illisible ou invalide à cette adresse.");
        return std::nullopt;
    }
    std::string modName;
    auto sig = makeSignature(proc, address, &modName, error, original);
    if (!sig) return std::nullopt;
    const std::string name = "cm_patch_" + moduleOffsetName(proc, address);
    // Cible d'un saut ou d'un appel nommée (symbole ou module+décalage) : commentaire stable d'un lancement à l'autre.
    const std::string text = ins->relativeBranch && ins->target ? ins->mnemonic + " " + proc.describeAddress(*ins->target)
                                                                : ins->text();
    std::string out = "// " + comment + "\n// " + proc.describeAddress(address) + " : " + text + "\n[ENABLE]\n";
    out += modName.empty() ? "aobscan(" + name + ", " + *sig + ")\n"
                           : "aobscanmodule(" + name + ", " + modName + ", " + *sig + ")\n";
    out += "registersymbol(" + name + ")\n" + name + ":\n  db " + toHex(bytes.data(), bytes.size()) + "\n"
           "[DISABLE]\n" + name + ":\n  db " + toHex(orig.data(), orig.size()) + "\n"
           "unregistersymbol(" + name + ")\n";
    return out;
}

std::optional<std::string> injectionScript(const Process& proc, uint64_t address, std::string* error,
                                           const std::string& captureRegister, std::string* pointerSymbol)
{
    auto fail = [&](const std::string& e) -> std::optional<std::string> {
        if (error) *error = e;
        return std::nullopt;
    };
    if (!disassemblerAvailable()) return fail(T("Désassembleur indisponible (DollyDbg compilé sans Capstone)"));
    auto insns = disassemble(proc, address, 8);
    // Instructions recouvertes par le saut de 5 octets.
    std::vector<Instruction> stolen;
    size_t len = 0;
    for (auto& i : insns) {
        if (len >= 5) break;
        if (i.mnemonic == "db") return fail(T("Code illisible ou invalide à cette adresse."));
        stolen.push_back(i);
        len += i.bytes.size();
    }
    if (len < 5) return fail(T("Code illisible ou invalide à cette adresse."));
    std::string modName, err;
    auto sig = makeSignature(proc, address, &modName, &err);
    if (!sig) return fail(err);

    std::string copied;
    for (auto& i : stolen) {
        std::string text = i.text();
        if (i.relativeBranch && i.target) {
            // Saut ou appel relatif : cible absolue, réassemblée en rel32 depuis la zone allouée.
            text = i.mnemonic + " " + addressExpression(proc, *i.target);
        } else if (auto t = i.ripTarget()) {
            // [rip ± X] : remplacé par l'adresse visée, que l'assembleur rend relative à la nouvelle position.
            const size_t open = text.find('['), close = text.find(']', open);
            if (open != std::string::npos && close != std::string::npos)
                text = text.substr(0, open + 1) + addressExpression(proc, *t) + text.substr(close);
        }
        copied += "  " + text + "\n";
    }
    const std::string off = moduleOffsetName(proc, address);
    const std::string name = "cm_inject_" + off;
    std::string capture, ptr;
    if (!captureRegister.empty()) {
        capture = register64Name(captureRegister);
        if (capture.empty()) return fail(T("Registre inconnu : ") + captureRegister);
        ptr = pointerSymbol && !pointerSymbol->empty() ? *pointerSymbol : "p_" + off;
        if (pointerSymbol) *pointerSymbol = ptr;
    }
    std::string orig;
    for (auto& i : stolen) orig += (orig.empty() ? "" : " ") + toHex(i.bytes.data(), i.bytes.size());
    std::string out = "[ENABLE]\n";
    out += std::string("// ") + T("Injection de code à ") + proc.describeAddress(address) + "\n";
    out += modName.empty() ? "aobscan(" + name + ", " + *sig + ")\n"
                           : "aobscanmodule(" + name + ", " + modName + ", " + *sig + ")\n";
    out += "alloc(newmem, 1000, " + name + ")\n"
           "label(code)\n"
           "label(return)\n";
    if (!ptr.empty())
        out += "label(" + ptr + ")\n"
               "registersymbol(" + ptr + ")\n"
               "// " + T("Les valeurs de la structure s'écrivent [") + ptr + "]+" + T("décalage") + "\n";
    out += "\nnewmem:\n";
    if (!ptr.empty()) out += "  mov [" + ptr + "], " + capture + "\n";
    else out += "  // " + std::string(T("votre code ici (nombres en hexadécimal, #10 = décimal)")) + "\n";
    out += "\n"
           "code:\n" +
           copied +
           "  jmp return\n";
    if (!ptr.empty()) out += ptr + ":\n  dq 0\n";
    out += "\n" +
           name + ":\n"
           "  jmp newmem\n";
    if (len > 5) {
        char n[8];
        std::snprintf(n, sizeof n, "%X", static_cast<unsigned>(len - 5));
        out += std::string("  nop ") + n + "\n";
    }
    out += "return:\n"
           "registersymbol(" + name + ")\n"
           "\n"
           "[DISABLE]\n" +
           name + ":\n"
           "  db " + orig + "\n"
           "unregistersymbol(" + name + ")\n";
    if (!ptr.empty()) out += "unregistersymbol(" + ptr + ")\n";
    out += "dealloc(newmem)\n";
    return out;
}

void sweepCode(const Process& proc, const std::string& module, const SweepOptions& opt,
               const std::function<bool(const Instruction&)>& visit)
{
    uint64_t lo = 0, hi = ~0ull;
    if (!module.empty()) {
        auto m = proc.findModule(module);
        if (!m) return;
        lo = m->base;
        hi = m->end();
    }
    std::vector<std::pair<uint64_t, uint64_t>> ranges;
    uint64_t total = 0, done = 0;
    for (auto& r : proc.regions())
        if (r.readable && r.executable && r.end() > lo && r.base < hi && r.file.rfind("/dev/", 0) != 0) {
            ranges.emplace_back(std::max(r.base, lo), std::min(r.end(), hi));
            total += ranges.back().second - ranges.back().first;
        }
    constexpr size_t kChunk = 64 * 1024, kTail = 16;
    std::vector<uint8_t> buf(kChunk + kTail);
    for (auto [start, end] : ranges) {
        uint64_t a = start;
        while (a < end) {
            if (opt.cancel && *opt.cancel) return;
            const size_t want = static_cast<size_t>(std::min<uint64_t>(buf.size(), end - a));
            const size_t got = proc.read(a, buf.data(), want);
            if (got == 0) break;
            const bool last = a + got >= end;
            uint64_t next = a + got;
            const bool is64 = proc.codeIs64(a);
            const auto stream = disassemble(buf.data(), got, a, is64, ~size_t(0));
            // Après des données sautées, le décodage d'ensemble peut être décalé : quelques instructions sont alors
            // décodées à part, jusqu'à ce que les deux se rejoignent.
            std::vector<Instruction> local;
            size_t k = 0, l = 0;
            for (uint64_t pos = a; pos < a + got;) {
                while (k < stream.size() && stream[k].address < pos) ++k;
                const Instruction* ins = nullptr;
                if (k < stream.size() && stream[k].address == pos) ins = &stream[k];
                else {
                    while (l < local.size() && local[l].address < pos) ++l;
                    if (l >= local.size() || local[l].address != pos) {
                        local = disassemble(buf.data() + (pos - a), got - static_cast<size_t>(pos - a), pos, is64, 32);
                        l = 0;
                    }
                    if (local.empty()) break;
                    ins = &local[l];
                }
                // Une instruction près de la fin du morceau peut être coupée : elle sera relue au suivant.
                if (!last && pos + kTail > a + got) {
                    next = pos;
                    break;
                }
                if (opt.data && !opt.data->empty()) {
                    const auto span = opt.data->lower_bound(ins->end()); // la première qui commence après l'instruction
                    if (span != opt.data->begin() && std::prev(span)->second > pos) {
                        pos = std::prev(span)->second;
                        next = std::max(next, pos);
                        continue;
                    }
                }
                pos = ins->end();
                if (!visit(*ins)) return;
            }
            done += next - a;
            if (opt.progress && total) opt.progress(static_cast<double>(done) / static_cast<double>(total), opt.progressData);
            a = std::max(next, a + 1);
        }
    }
}

std::vector<Instruction> disassemble(const Process& proc, uint64_t address, size_t maxCount)
{
    std::vector<uint8_t> buf(maxCount * 16 + 16);
    size_t got = proc.read(address, buf.data(), buf.size());
    if (got == 0) return {};
    return disassemble(buf.data(), got, address, proc.codeIs64(address), maxCount);
}

std::optional<Instruction> disassembleOne(const Process& proc, uint64_t address)
{
    auto v = disassemble(proc, address, 1);
    if (v.empty()) return std::nullopt;
    return v[0];
}

std::optional<Instruction> previousInstruction(const Process& proc, uint64_t address)
{
    constexpr size_t kBack = 48;
    if (address < kBack) return std::nullopt;
    uint8_t buf[kBack];
    if (!proc.readExact(address - kBack, buf, kBack)) return std::nullopt;
    // Vote : on décode depuis plusieurs points de départ et on garde la dernière
    // instruction qui tombe exactement sur 'address'.
    std::map<uint64_t, int> votes;
    std::map<uint64_t, Instruction> byAddr;
    for (size_t start = 0; start < kBack; ++start) {
        auto ins = disassemble(buf + start, kBack - start, address - kBack + start, proc.codeIs64(address), 64);
        uint64_t pos = address - kBack + start;
        const Instruction* last = nullptr;
        for (auto& i : ins) {
            if (i.mnemonic == "db") {
                last = nullptr;
                break;
            }
            pos = i.address + i.bytes.size();
            last = &i;
            if (pos >= address) break;
        }
        if (last && pos == address) {
            votes[last->address] += 1;
            byAddr[last->address] = *last;
        }
    }
    if (votes.empty()) return std::nullopt;
    auto best = votes.begin();
    for (auto it = votes.begin(); it != votes.end(); ++it)
        if (it->second > best->second) best = it;
    return byAddr[best->first];
}

// Code à 'address' tel qu'avant un patch : octets lus, les premiers remplacés par 'original'.
static std::vector<Instruction> originalCode(const Process& proc, uint64_t address, size_t count, const std::vector<uint8_t>* original)
{
    if (!original) return disassemble(proc, address, count);
    std::vector<uint8_t> buf(count * 16 + 16);
    const size_t got = std::max(proc.read(address, buf.data(), buf.size()), std::min(original->size(), buf.size()));
    std::copy_n(original->begin(), std::min(original->size(), buf.size()), buf.begin());
    return disassemble(buf.data(), got, address, proc.codeIs64(address), count);
}

std::optional<std::string> makeSignature(const Process& proc, uint64_t address, std::string* moduleName,
                                         std::string* error, const std::vector<uint8_t>* original)
{
    auto mod = proc.moduleAt(address);
    uint64_t s = mod ? mod->base : 0, e = mod ? mod->end() : ~0ull;
    if (moduleName) *moduleName = mod ? mod->name : "";
    auto insns = originalCode(proc, address, 24, original);
    std::string pattern;
    for (auto& i : insns) {
        for (size_t k = 0; k < i.bytes.size(); ++k) {
            bool wild = false;
            if (i.dispSize >= 4 && k >= i.dispOffset && k < size_t(i.dispOffset) + i.dispSize) wild = true;
            if (i.relativeBranch && i.immSize >= 4 && k >= i.immOffset && k < size_t(i.immOffset) + i.immSize) wild = true;
            if (!pattern.empty()) pattern += ' ';
            pattern += wild ? "??" : toHex(&i.bytes[k], 1);
        }
        if (pattern.size() >= 8) {
            auto hits = aobScan(proc, pattern, s, e, 2);
            if (hits.size() == 1 && hits[0] == address) return pattern;
            // Code d'origine sous un patch : la mémoire ne le montre plus à 'address' ; unique s'il n'est nulle part ailleurs.
            if (original && hits.empty()) return pattern;
        }
        if (pattern.size() > 64 * 3) break;
    }
    if (error) *error = T("Impossible de trouver une signature unique (code trop répétitif).");
    return std::nullopt;
}

} // namespace cm
