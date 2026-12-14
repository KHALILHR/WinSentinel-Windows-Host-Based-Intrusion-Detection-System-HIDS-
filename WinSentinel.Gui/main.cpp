// WinSentinelGui — interface graphique de WinSentinel (Win32, C++17).
// Onglets : processus, fichier, clés Run, services, tâches planifiées, surveillance, rejeu et journal.
// Mêmes collecteurs en lecture seule, même moteur de règles et mêmes journaux que l'agent en console.

#include "MainWindow.h"

#include <windows.h>
#include <commctrl.h>
#include <objbase.h>
#include <shellapi.h>

#include <string>
#include <vector>

int WINAPI wWinMain(_In_ HINSTANCE instance, _In_opt_ HINSTANCE, _In_ LPWSTR, _In_ int show)
{
    // Aucune DLL chargée depuis le dossier courant.
    SetDllDirectoryW(L"");
    // Dialogues d'ouverture et d'enregistrement : COM en appartement monothread sur le fil de l'interface.
    const HRESULT com = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);

    INITCOMMONCONTROLSEX controls{};
    controls.dwSize = sizeof(controls);
    controls.dwICC = ICC_LISTVIEW_CLASSES | ICC_TAB_CLASSES | ICC_BAR_CLASSES | ICC_STANDARD_CLASSES;
    InitCommonControlsEx(&controls);

    std::vector<std::wstring> args;
    int argc = 0;
    if (LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc)) {
        for (int i = 1; i < argc; ++i) {
            args.emplace_back(argv[i]);
        }
        LocalFree(argv);
    }
    StartOptions options;
    std::wstring error;
    if (!ParseStartOptions(args, options, error)) {
        MessageBoxW(nullptr, error.c_str(), L"WinSentinel", MB_OK | MB_ICONINFORMATION);
    }

    int code = 1;
    {
        MainWindow window;
        if (window.Create(instance, show, options)) {
            MSG message{};
            while (GetMessageW(&message, nullptr, 0, 0) > 0) {
                if (!window.PreTranslate(message)) {
                    TranslateMessage(&message);
                    DispatchMessageW(&message);
                }
            }
            code = static_cast<int>(message.wParam);
        }
    }
    if (SUCCEEDED(com)) {
        CoUninitialize();
    }
    return code;
}
