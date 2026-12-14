#pragma once
// Fenêtre principale : onglets, barre d'état, glisser-déposer, raccourcis clavier, mise à l'échelle et
// fermeture différée tant qu'une session écrit dans ses journaux.

#include "Pages.h"

#include <windows.h>

#include <memory>
#include <optional>
#include <string>
#include <vector>

// Options de la ligne de commande de WinSentinelGui.exe.
struct StartOptions {
    std::optional<PageId> page;
    std::wstring file;     // --file : analyse ce fichier
    std::wstring replay;   // --replay : rejoue ce scénario (sans journal)
    std::wstring journal;  // --journal : ouvre ce journal
};

// Analyse la ligne de commande ; faux avec un message d'usage si une option est inconnue.
bool ParseStartOptions(const std::vector<std::wstring>& args, StartOptions& options, std::wstring& error);

class MainWindow {
public:
    bool Create(HINSTANCE instance, int show, const StartOptions& options);
    HWND hwnd() const { return hwnd_; }

    // Raccourcis (F5, Ctrl+Tab, Ctrl+1…8) et navigation au clavier ; vrai si le message est traité.
    bool PreTranslate(MSG& message);

    void ShowPage(PageId page);
    void OpenInPage(PageId page, const std::wstring& path);
    void SessionFinished();
    bool closing() const { return closing_; }

private:
    static LRESULT CALLBACK Proc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam);
    LRESULT Handle(UINT message, WPARAM wParam, LPARAM lParam);
    void OnCreate();
    void Layout();
    void OnDpiChanged(UINT dpi, const RECT& suggested);
    void OnClose();
    void OnDrop(HDROP drop);
    void ShowAbout();
    Page* Current() const;
    bool AnyBusy() const;

    HWND hwnd_ = nullptr;
    HWND tabs_ = nullptr;
    HWND status_ = nullptr;
    std::vector<std::unique_ptr<Page>> pages_;
    int current_ = -1;
    bool closing_ = false;
};
