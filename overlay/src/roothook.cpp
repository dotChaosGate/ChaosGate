#include "roothook.h"

#include <atomic>
#include <cstring>
#include <mutex>

#include "codewrite.h"
#include "log.h"
#include "memory.h"
#include "roottrap.h"
#include "safemem.h"

// Self-test target: the prologue of the client's watched functions, with a .pdata entry.
extern "C" uint64_t CgHookProbe(uint64_t a, uint64_t b, uint64_t c, uint64_t d);
asm(R"(
    .text
    .globl CgHookProbe
    .def CgHookProbe; .scl 2; .type 32; .endef
    .balign 16
CgHookProbe:
    .seh_proc CgHookProbe
    pushq %rbp
    .seh_pushreg %rbp
    pushq %r15
    .seh_pushreg %r15
    pushq %r14
    .seh_pushreg %r14
    .seh_endprologue
    leaq (%rcx,%rdx,2), %rax
    leaq (%rax,%r8,4), %rax
    leaq (%rax,%r9,8), %rax
    popq %r14
    popq %r15
    popq %rbp
    ret
    .seh_endproc
)");

namespace cg::roothook {
namespace {

constexpr uint32_t kJump = 5, kMaxMoved = 20;
constexpr uint32_t kStubSize = 128, kRecordSize = 64;
constexpr uint32_t kCodeBytes = kMaxSites * kStubSize, kArenaBytes = kCodeBytes + kMaxSites * kRecordSize;

struct Record {
    uint64_t rcx, rdx, r8, r9, rsp, hits, unused[2];
};
static_assert(sizeof(Record) == kRecordSize);

struct Site {
    std::atomic<uint64_t> at{0}; // published last; never changes afterwards
    uint64_t stub = 0;
    Record* record = nullptr;
    uint8_t moved = 0;
    uint8_t orig[kJump] = {}, jump[kJump] = {};
    uint32_t refs = 0; // g_hookMutex
};
// The last site is the self-test's.
constexpr int kSelfTestSite = (int)kMaxSites;
Site g_sites[kMaxSites + 1];
// Client sites fill from 0, so readers stop at this count.
std::atomic<uint32_t> g_count{0};
std::atomic<bool> g_selfTest{false};
// Address range of the published client sites; most reads are outside it.
std::atomic<uint64_t> g_low{~0ull}, g_high{0};
std::mutex g_hookMutex;
uint8_t* g_arena = nullptr;
bool g_arenaFailed = false;

template <class Fn>
bool AnySite(Fn&& fn)
{
    const uint32_t n = g_count.load(std::memory_order_acquire);
    for (uint32_t i = 0; i < n; i++)
        if (fn(g_sites[i]))
            return true;
    return g_selfTest.load(std::memory_order_acquire) && fn(g_sites[kSelfTestSite]);
}

// Length of one instruction that runs the same at another address, 0 for any other.
uint32_t MovableOne(const uint8_t* b, uint32_t left)
{
    uint8_t p[8] = {};
    memcpy(p, b, left < sizeof(p) ? left : sizeof(p));
    const uint32_t rex = (p[0] & 0xF0) == 0x40 ? 1 : 0;
    const bool wide = rex && (p[0] & 8);
    const uint8_t op = p[rex], modrm = p[rex + 1], sib = p[rex + 2];
    if (op >= 0x50 && op <= 0x57)
        return rex + 1;
    if (op >= 0xB8 && op <= 0xBF && !wide)
        return rex + 5;
    if (wide && modrm == 0xEC && !(p[0] & 1)) { // sub rsp, imm
        if (op == 0x83)
            return rex + 3;
        if (op == 0x81)
            return rex + 6;
    }
    if ((op == 0x89 || op == 0x8B || op == 0x31 || op == 0x33 || op == 0x85) && modrm >> 6 == 3) // register to register
        return rex + 2;
    if (op == 0x89 || (op == 0x8D && wide)) { // [rsp + disp] forms
        if ((modrm & 7) == 4 && sib == 0x24 && !(rex && (p[0] & 1))) {
            if (modrm >> 6 == 1)
                return rex + 4;
            if (modrm >> 6 == 2)
                return rex + 7;
        }
    }
    return 0;
}

// A branch from the function's own body into the bytes under the jmp. Read as raw bytes, so it may refuse too much.
bool BranchesInto(uint64_t at, uint32_t moved, uint64_t end)
{
    const uint64_t lo = at + 1, hi = at + kJump;
    for (uint64_t p = at + moved; p + 2 <= end; p++) {
        const uint8_t* b = (const uint8_t*)p;
        if ((b[0] >= 0x70 && b[0] <= 0x7F) || b[0] == 0xEB || (b[0] >= 0xE0 && b[0] <= 0xE3)) {
            const uint64_t to = p + 2 + (int64_t)(int8_t)b[1];
            if (to >= lo && to < hi)
                return true;
        }
        const uint32_t skip = b[0] == 0xE9 ? 1 : b[0] == 0x0F && (b[1] & 0xF0) == 0x80 ? 2 : 0;
        if (skip && p + skip + 4 <= end) {
            int32_t rel;
            memcpy(&rel, b + skip, 4);
            const uint64_t to = p + skip + 4 + (int64_t)rel;
            if (to >= lo && to < hi)
                return true;
        }
    }
    return false;
}

struct Writer {
    uint8_t* out;
    uint64_t at;
    uint32_t n = 0;
    void Bytes(const void* p, uint32_t len)
    {
        memcpy(out + n, p, len);
        n += len;
    }
    void Rel32(uint64_t to)
    {
        const int32_t rel = (int32_t)(int64_t)(to - (at + n + 4));
        Bytes(&rel, 4);
    }
};

bool Reaches(uint64_t from, uint64_t to)
{
    const int64_t d = (int64_t)(to - from);
    return d > -0x7FFF0000ll && d < 0x7FFF0000ll;
}

uint32_t WriteStub(uint8_t* out, uint64_t at, const Record* rec, const uint8_t* moved, uint32_t movedLen, uint64_t resume)
{
    Writer w{out, at};
    const struct {
        uint8_t op[3];
        uint64_t to;
    } stores[] = {
        {{0x48, 0x89, 0x0D}, (uint64_t)&rec->rcx}, {{0x48, 0x89, 0x15}, (uint64_t)&rec->rdx}, {{0x4C, 0x89, 0x05}, (uint64_t)&rec->r8},
        {{0x4C, 0x89, 0x0D}, (uint64_t)&rec->r9},  {{0x48, 0x89, 0x25}, (uint64_t)&rec->rsp},
    };
    for (const auto& s : stores) {
        w.Bytes(s.op, 3);
        w.Rel32(s.to);
    }
    static const uint8_t inc[4] = {0xF0, 0x48, 0xFF, 0x05}; // lock inc qword [rip + rel32]
    w.Bytes(inc, 4);
    w.Rel32((uint64_t)&rec->hits);
    w.Bytes(moved, movedLen);
    static const uint8_t jmp = 0xE9;
    w.Bytes(&jmp, 1);
    w.Rel32(resume);
    return w.n;
}

uint8_t* NewArena(uint64_t base, uint64_t size)
{
    uint8_t* p = codewrite::AllocNearImage(base, size, kArenaBytes);
    if (!p)
        return nullptr;
    memset(p, 0xCC, kCodeBytes);
    DWORD old = 0;
    if (!VirtualProtect(p, kCodeBytes, PAGE_EXECUTE_READ, &old)) {
        VirtualFree(p, 0, MEM_RELEASE);
        return nullptr;
    }
    return p;
}

// Fills an unpublished site. The bytes at address were read through codewrite, so no live patch is among them.
bool Build(Site& s, uint8_t* arena, uint32_t index, uint64_t address, const uint8_t* code, uint32_t moved)
{
    uint8_t* stub = arena + index * kStubSize;
    s.record = (Record*)(arena + kCodeBytes + index * kRecordSize);
    if (!Reaches(address, (uint64_t)stub) || !Reaches((uint64_t)stub, address))
        return false;
    uint8_t bytes[kStubSize];
    memset(bytes, 0xCC, sizeof(bytes));
    WriteStub(bytes, (uint64_t)stub, s.record, code, moved, address + moved);
    DWORD old = 0, tmp = 0;
    // Execute stays on: other stubs on the page may be running.
    if (!VirtualProtect(stub, kStubSize, PAGE_EXECUTE_READWRITE, &old))
        return false;
    memcpy(stub, bytes, sizeof(bytes));
    VirtualProtect(stub, kStubSize, PAGE_EXECUTE_READ, &tmp);
    FlushInstructionCache(GetCurrentProcess(), stub, kStubSize);
    s.stub = (uint64_t)stub;
    s.moved = (uint8_t)moved;
    memcpy(s.orig, code, kJump);
    s.jump[0] = 0xE9;
    const int32_t rel = (int32_t)(int64_t)((uint64_t)stub - (address + kJump));
    memcpy(s.jump + 1, &rel, 4);
    return true;
}

// int3 first, so no thread enters; then the threads already inside leave; then the whole jmp in one write.
uint8_t Install(Site& s, uint64_t address, ClearFn clear, const char** why)
{
    uint8_t r = codewrite::TrapByte(address, s.moved, s.orig[0], 0xCC, true);
    if (r != codewrite::kDone) {
        *why = r == codewrite::kRefused ? "a code patch covers it" : "the entry could not be written";
        return r;
    }
    uint8_t held[kJump];
    memcpy(held, s.orig, kJump);
    held[0] = 0xCC;
    if (!clear(address + 1, address + kJump)) {
        *why = "a thread stayed inside the entry";
        r = codewrite::kNotRestored;
    } else {
        r = codewrite::EntryBytes(address, kJump, held, s.jump, true);
        if (r != codewrite::kDone)
            *why = "the entry changed while it was hooked";
    }
    if (r != codewrite::kDone)
        codewrite::TrapByte(address, s.moved, 0xCC, s.orig[0], false);
    return r;
}

int ArmIn(uint64_t address, bool selfTest, ClearFn clear, uint32_t* reason)
{
    *reason = roottrap::kNotPatchable;
    // One write must cover the jmp.
    if (!address || (address & 7) > 8 - kJump)
        return -1;
    DWORD64 image = 0;
    const RUNTIME_FUNCTION* fn = RtlLookupFunctionEntry(address, &image, nullptr);
    if (!fn || image + fn->BeginAddress != address)
        return -1;
    const uint64_t end = image + fn->EndAddress;
    const char* why = nullptr;
    int index = -1;
    {
        std::lock_guard<std::mutex> l(g_hookMutex);
        const uint32_t count = g_count.load(std::memory_order_relaxed);
        if (selfTest) {
            if (g_sites[kSelfTestSite].at.load(std::memory_order_relaxed))
                index = kSelfTestSite;
        } else {
            for (uint32_t i = 0; i < count && index < 0; i++)
                if (g_sites[i].at.load(std::memory_order_relaxed) == address)
                    index = (int)i;
        }
        if (index < 0) {
            uint8_t code[kMaxMoved] = {};
            const uint32_t have = (uint32_t)(end - address < kMaxMoved ? end - address : kMaxMoved);
            for (uint32_t i = 0; i < have; i += 4) {
                const uint8_t read = codewrite::ReadUnpatched(address + i, have - i < 4 ? have - i : 4, code + i);
                if (read == codewrite::kRefused && i < kJump) {
                    *reason = roottrap::kCodePatched;
                    return -1;
                }
                if (read != codewrite::kDone)
                    break;
            }
            const uint32_t moved = MovableLength(code, have);
            if (!moved || BranchesInto(address, moved, end))
                return -1;
            if (!selfTest && count == kMaxSites)
                return -1;
            uint8_t* arena = nullptr;
            if (selfTest) {
                auto* nt = (const IMAGE_NT_HEADERS*)(image + ((const IMAGE_DOS_HEADER*)image)->e_lfanew);
                arena = NewArena(image, nt->OptionalHeader.SizeOfImage);
            } else {
                uint64_t base = 0, size = 0;
                if (!g_arena && !g_arenaFailed && memory::ClientImage(&base, &size))
                    g_arenaFailed = !(g_arena = NewArena(base, size));
                arena = g_arena;
            }
            index = selfTest ? kSelfTestSite : (int)count;
            Site& s = g_sites[index];
            if (!arena || !Build(s, arena, selfTest ? 0 : count, address, code, moved))
                return -1;
            s.at.store(address, std::memory_order_release);
            if (selfTest) {
                g_selfTest.store(true, std::memory_order_release);
            } else {
                if (address < g_low.load(std::memory_order_relaxed))
                    g_low.store(address, std::memory_order_release);
                if (address + kJump > g_high.load(std::memory_order_relaxed))
                    g_high.store(address + kJump, std::memory_order_release);
                g_count.store(count + 1, std::memory_order_release);
            }
        }
        Site& s = g_sites[index];
        if (s.refs == 0) {
            const uint8_t r = Install(s, address, clear, &why);
            if (r != codewrite::kDone) {
                *reason = r == codewrite::kRefused ? roottrap::kCodePatched : roottrap::kNotPatchable;
                index = -1;
            }
        }
        if (index >= 0)
            s.refs++;
    }
    if (why)
        Log("memory: entry hook at 0x%llX not placed: %s", (unsigned long long)address, why);
    if (index >= 0)
        *reason = roottrap::kOk;
    return index;
}

using ProbeFn = uint64_t (*)(uint64_t, uint64_t, uint64_t, uint64_t);
ProbeFn volatile g_probeFn = &CgHookProbe;

// No C++ objects here: __try needs a frame without unwinding.
bool CallGuarded(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t* out)
{
    __try
    {
        *out = g_probeFn(a, b, c, d);
        return true;
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        return false;
    }
}

} // namespace

uint32_t MovableLength(const uint8_t* code, uint32_t len)
{
    uint32_t n = 0;
    while (n < kJump) {
        const uint32_t one = n < len ? MovableOne(code + n, len - n) : 0;
        if (!one || n + one > len || n + one > kMaxMoved)
            return 0;
        n += one;
    }
    return n;
}

int Arm(uint64_t address, ClearFn clear, uint32_t* reason) { return ArmIn(address, false, clear, reason); }

void Disarm(int site)
{
    if (site < 0 || site > kSelfTestSite)
        return;
    Site& s = g_sites[site];
    uint8_t r;
    {
        std::lock_guard<std::mutex> l(g_hookMutex);
        if (!s.refs || --s.refs)
            return;
        // One instruction covers the bytes now, so no thread can stand inside them.
        r = codewrite::EntryBytes(s.at.load(std::memory_order_relaxed), kJump, s.jump, s.orig, false);
    }
    if (r != codewrite::kDone)
        Log("memory: entry hook at 0x%llX: %s", (unsigned long long)s.at.load(),
            r == codewrite::kMismatch ? "bytes changed by someone else, left alone" : "not restored (VirtualProtect failed)");
}

uint64_t Hits(int site)
{
    return site >= 0 && site <= kSelfTestSite && g_sites[site].record ? __atomic_load_n(&g_sites[site].record->hits, __ATOMIC_ACQUIRE) : 0;
}

void Args(int site, uint64_t out[5])
{
    const Record* r = g_sites[site].record;
    out[0] = __atomic_load_n(&r->rcx, __ATOMIC_RELAXED);
    out[1] = __atomic_load_n(&r->rdx, __ATOMIC_RELAXED);
    out[2] = __atomic_load_n(&r->r8, __ATOMIC_RELAXED);
    out[3] = __atomic_load_n(&r->r9, __ATOMIC_RELAXED);
    out[4] = __atomic_load_n(&r->rsp, __ATOMIC_RELAXED);
}

bool Handle(CONTEXT& c, uint64_t ex)
{
    // Windows reports the int3 itself; a host that reports the next byte is accepted too.
    return AnySite([&](Site& s) {
        const uint64_t at = s.at.load(std::memory_order_acquire);
        if (!at || (ex != at && ex != at + 1) || (c.Rip != at && c.Rip != at + 1))
            return false;
        c.Rip = s.stub;
        return true;
    });
}

bool AnyPublished() { return g_count.load(std::memory_order_acquire) != 0; }

uint8_t Original(uint64_t address, uint8_t current)
{
    if (address < g_low.load(std::memory_order_acquire) || address >= g_high.load(std::memory_order_acquire))
        return current;
    uint8_t out = current;
    AnySite([&](Site& s) {
        const uint64_t i = address - s.at.load(std::memory_order_acquire);
        if (i >= kJump)
            return false;
        if (current == s.jump[i] || (i == 0 && current == 0xCC))
            out = s.orig[i];
        return true;
    });
    return out;
}

void Substitute(uint64_t address, uint8_t* buf, uint32_t len)
{
    if (address + len <= g_low.load(std::memory_order_acquire) || address >= g_high.load(std::memory_order_acquire))
        return;
    const uint32_t n = g_count.load(std::memory_order_acquire);
    for (uint32_t k = 0; k < n; k++) {
        const Site& s = g_sites[k];
        const uint64_t at = s.at.load(std::memory_order_acquire);
        for (uint32_t i = 0; i < kJump; i++) {
            const uint64_t off = at + i - address;
            if (off < len && (buf[off] == s.jump[i] || (i == 0 && buf[off] == 0xCC)))
                buf[off] = s.orig[i];
        }
    }
}

uint32_t Hidden(uint8_t key, uint64_t* out, uint32_t max)
{
    uint32_t found = 0;
    const uint32_t n = g_count.load(std::memory_order_acquire);
    for (uint32_t k = 0; k < n; k++) {
        const Site& s = g_sites[k];
        const uint64_t at = s.at.load(std::memory_order_acquire);
        for (uint32_t i = 0; i < kJump && found < max; i++)
            if (s.orig[i] == key && *(const volatile uint8_t*)(at + i) != key)
                out[found++] = at + i;
    }
    return found;
}

bool SelfTest(ClearFn clear, double* usPerHit, const char** failure)
{
    *usPerHit = 0;
    *failure = nullptr;
    uint32_t reason = 0;
    const int site = ArmIn((uint64_t)&CgHookProbe, true, clear, &reason);
    if (site < 0) {
        *failure = "the probe could not be hooked";
        return false;
    }
    LARGE_INTEGER f, t0, t1;
    QueryPerformanceFrequency(&f);
    constexpr int kCalls = 256;
    const uint64_t base = Hits(site);
    uint64_t out = 0, args[5];
    bool ok = true;
    QueryPerformanceCounter(&t0);
    for (uint64_t i = 0; ok && i < kCalls; i++) {
        const uint64_t a = 0x7000 + i * 0x111;
        ok = CallGuarded(a, 2, 3, 4, &out) && out == a + 48 && Hits(site) == base + i + 1;
        Args(site, args);
        ok = ok && args[0] == a && args[1] == 2 && args[2] == 3 && args[3] == 4;
    }
    QueryPerformanceCounter(&t1);
    if (!ok)
        *failure = "a hooked call was not recorded or gave a wrong result";
    Disarm(site);
    const uint64_t before = Hits(site);
    if (ok && !(CallGuarded(1, 0, 0, 0, &out) && out == 1 && Hits(site) == before)) {
        ok = false;
        *failure = "the probe still records after the hook was taken off";
    }
    *usPerHit = (t1.QuadPart - t0.QuadPart) * 1e6 / (double)f.QuadPart / kCalls;
    return ok;
}

} // namespace cg::roothook
