#pragma once
// Pages de la fenêtre principale, une par onglet. Chaque page est une fenêtre enfant qui reçoit les
// notifications de ses contrôles ; les lectures longues tournent sur un autre fil et reviennent par message.

#include "Ui.h"

#include <windows.h>
#include <commctrl.h>

#include <memory>
#include <string>

class Page {
public:
    explicit Page(std::wstring title) : title_(std::move(title)) {}
    virtual ~Page() = default;
    Page(const Page&) = delete;
    Page& operator=(const Page&) = delete;

    static void RegisterWindowClass(HINSTANCE instance);
    bool Create(HWND parent);
    HWND hwnd() const { return hwnd_; }
    const std::wstring& title() const { return title_; }
    const std::wstring& status() const { return status_; }

    void Activate(bool active);  // onglet sélectionné ou quitté ; le premier affichage lance OnFirstShow
    void Resize(int width, int height) { OnLayout(width, height); }

    virtual void Refresh() {}                                      // F5
    virtual void DefaultAction() {}                                // Entrée dans une zone de saisie
    virtual bool AcceptsFiles() const { return false; }            // glisser-déposer
    virtual void OpenPath(const std::wstring&) {}                  // fichier déposé ou ouvert par une autre page
    virtual bool Busy() const { return false; }                    // session en cours : fermeture différée
    virtual void RequestStop() {}
    virtual void OnDpiChanged() {}

protected:
    virtual void OnCreate() = 0;
    virtual void OnLayout(int width, int height) = 0;
    virtual void OnFirstShow() {}
    virtual void OnCommand(int /*id*/, int /*code*/) {}
    virtual bool OnNotify(const NMHDR* /*header*/, LRESULT& /*result*/) { return false; }
    virtual void OnResult(std::unique_ptr<ui::Posted> /*result*/) {}
    virtual void OnSession(std::unique_ptr<ui::Posted> /*event*/) {}
    virtual void OnTimer(UINT_PTR /*id*/) {}
    // Couleur du texte d'un libellé (CLR_INVALID : couleur du système).
    virtual COLORREF LabelColor(HWND /*label*/) const { return CLR_INVALID; }

    void SetStatus(std::wstring text);  // affiché dans la barre d'état quand la page est visible
    bool active() const { return active_; }
    int Margin() const { return ui::Scale(10); }
    int RowHeight() const { return ui::Scale(26); }

private:
    static LRESULT CALLBACK Proc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam);

    HWND hwnd_ = nullptr;
    std::wstring title_;
    std::wstring status_;
    bool active_ = false;
    bool shown_ = false;
};

// Ordre des onglets.
enum class PageId { Processes, File, RunKeys, Services, Tasks, Monitor, Replay, Journal, Count };

std::unique_ptr<Page> MakeProcessPage();
std::unique_ptr<Page> MakeFilePage();
std::unique_ptr<Page> MakeRunKeysPage();
std::unique_ptr<Page> MakeServicesPage();
std::unique_ptr<Page> MakeTasksPage();
std::unique_ptr<Page> MakeMonitorPage();
std::unique_ptr<Page> MakeReplayPage();
std::unique_ptr<Page> MakeJournalPage();

// Actions de la fenêtre principale, utilisables par les pages (MainWindow.cpp).
namespace app {
void ShowPage(PageId page);
void OpenInPage(PageId page, const std::wstring& path);  // affiche la page et lui confie le fichier
void SessionFinished();                                  // une session s'est terminée : fermeture différée possible
bool Closing();                                          // fermeture demandée : pas de boîte de dialogue
}  // namespace app
