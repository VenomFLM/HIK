#include "KeyComboPatch.h"
#include <Windows.h>
#include <cstdint>

namespace {

    uintptr_t GetModuleBase()
    {
        return reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
    }

    uintptr_t GetSoldierIdAddr1()
    {
        static uintptr_t addr = 0;
        if (!addr)
        {
            uintptr_t base = GetModuleBase();
            if (base) addr = base + (0x142BD409C - 0x140000000);
        }
        return addr;
    }

    uintptr_t GetSoldierIdAddr2()
    {
        static uintptr_t addr = 0;
        if (!addr)
        {
            uintptr_t base = GetModuleBase();
            if (base) addr = base + (0x142BD4E9C - 0x140000000);
        }
        return addr;
    }

    uintptr_t ScanPattern(const uint8_t* pattern, size_t len)
    {
        uintptr_t base = GetModuleBase();
        if (!base) return 0;
        IMAGE_DOS_HEADER* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
        IMAGE_NT_HEADERS* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
        DWORD codeSize = nt->OptionalHeader.SizeOfCode;
        DWORD codeBase = nt->OptionalHeader.BaseOfCode;
        const uint8_t* start = reinterpret_cast<const uint8_t*>(base + codeBase);
        const uint8_t* end = start + codeSize - len;
        for (const uint8_t* p = start; p <= end; ++p)
        {
            if (memcmp(p, pattern, len) == 0)
                return reinterpret_cast<uintptr_t>(p);
        }
        return 0;
    }

    constexpr uint8_t PATCH_PATTERN[] = { 0x41,0x89,0x11,0x45,0x89,0x41,0x04,0x44,0x09,0xC3 };
    constexpr size_t PATCH_PATTERN_LEN = sizeof(PATCH_PATTERN);
    constexpr ptrdiff_t PATCH_OFFSET = 3;

    uintptr_t GetPatchAddress()
    {
        static uintptr_t cached = 0;
        if (cached) return cached;
        uintptr_t addr = ScanPattern(PATCH_PATTERN, PATCH_PATTERN_LEN);
        if (addr) cached = addr + PATCH_OFFSET;
        return cached;
    }

    constexpr uint16_t NEUTRAL_VALUE = 65535;
    constexpr uint8_t NOP_BYTES[] = { 0x90,0x90,0x90,0x90,0x90 };
    constexpr size_t PATCH_SIZE = sizeof(NOP_BYTES);

    static bool g_PatchActive = false;
    static uint8_t g_OriginalBytes[PATCH_SIZE] = {};
    static bool g_OriginalBytesSaved = false;

    bool SaveOriginalBytes()
    {
        uintptr_t addr = GetPatchAddress();
        if (!addr) return false;
        MEMORY_BASIC_INFORMATION mbi;
        if (!VirtualQuery(reinterpret_cast<void*>(addr), &mbi, sizeof(mbi)))
            return false;
        if (mbi.State != MEM_COMMIT || mbi.Protect == PAGE_NOACCESS)
            return false;
        void* p = reinterpret_cast<void*>(addr);
        DWORD old;
        if (!VirtualProtect(p, PATCH_SIZE, PAGE_EXECUTE_READWRITE, &old))
            return false;
        memcpy(g_OriginalBytes, p, PATCH_SIZE);
        g_OriginalBytesSaved = true;
        VirtualProtect(p, PATCH_SIZE, old, &old);
        return true;
    }

    bool EnablePatch()
    {
        if (g_PatchActive) return true;
        uintptr_t addr = GetPatchAddress();
        if (!addr) return false;
        void* p = reinterpret_cast<void*>(addr);
        DWORD old;
        if (!VirtualProtect(p, PATCH_SIZE, PAGE_EXECUTE_READWRITE, &old))
            return false;
        memcpy(p, NOP_BYTES, PATCH_SIZE);
        VirtualProtect(p, PATCH_SIZE, old, &old);
        g_PatchActive = true;
        return true;
    }

    bool DisablePatch()
    {
        if (!g_PatchActive || !g_OriginalBytesSaved) return true;
        uintptr_t addr = GetPatchAddress();
        if (!addr) return false;
        void* p = reinterpret_cast<void*>(addr);
        DWORD old;
        if (!VirtualProtect(p, PATCH_SIZE, PAGE_EXECUTE_READWRITE, &old))
            return false;
        memcpy(p, g_OriginalBytes, PATCH_SIZE);
        VirtualProtect(p, PATCH_SIZE, old, &old);
        g_PatchActive = false;
        return true;
    }

    bool SafeReadU16(uintptr_t addr, uint16_t& out)
    {
        __try
        {
            out = *reinterpret_cast<uint16_t*>(addr);
            return true;
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            return false;
        }
    }

    bool IsInteractingWithSoldier()
    {
        uintptr_t addr1 = GetSoldierIdAddr1();
        uintptr_t addr2 = GetSoldierIdAddr2();
        if (!addr1 || !addr2) return false;
        uint16_t id1, id2;
        if (!SafeReadU16(addr1, id1) || !SafeReadU16(addr2, id2))
            return false;
        return (id1 != NEUTRAL_VALUE) || (id2 != NEUTRAL_VALUE);
    }

    DWORD WINAPI MonitorThread(LPVOID)
    {
        bool wasInteracting = false;
        while (true)
        {
            bool interacting = IsInteractingWithSoldier();
            if (interacting != wasInteracting)
            {
                if (interacting) EnablePatch();
                else           DisablePatch();
                wasInteracting = interacting;
            }
            Sleep(100);
        }
        return 0;
    }
}

namespace KeyComboPatch {
    void Iniciar()
    {
        if (!GetPatchAddress()) return;
        if (!SaveOriginalBytes()) return;
        CreateThread(nullptr, 0, MonitorThread, nullptr, 0, nullptr);
    }
}