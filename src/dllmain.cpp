#include <Windows.h>
#include "KeyComboPatch.h"

extern "C" __declspec(dllexport) int luaopen_HIK(void* L)
{
    KeyComboPatch::Iniciar();
    return 0;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID lpReserved)
{
    return TRUE;
}