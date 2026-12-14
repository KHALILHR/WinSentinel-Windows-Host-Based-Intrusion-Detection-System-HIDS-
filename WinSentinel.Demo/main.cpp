// Programme de démonstration bénin pour les essais en VM : affiche un texte et attend une touche.
// Il n'est volontairement pas signé, pour vérifier le statut « signature absente ».

#include <windows.h>

#include <conio.h>
#include <fcntl.h>
#include <io.h>

#include <cstdio>
#include <cwchar>
#include <string>

int wmain()
{
    (void)_setmode(_fileno(stdout), _O_U8TEXT);

    std::wstring path(32768, L'\0');
    const DWORD length = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    path.resize(length);

    std::wprintf(L"Programme de démonstration WinSentinel (bénin, non signé)\n"
                 L"PID    : %lu\n"
                 L"Chemin : %ls\n\n"
                 L"Appuyez sur une touche pour quitter...\n",
                 GetCurrentProcessId(), path.c_str());
    (void)_getwch();
    return 0;
}
