#include "MainWindow.h"

#include "resource.h"
#include "Ui.h"

#include "../WinSentinel/Console.h"

#include <shellapi.h>

#include <algorithm>
#include <cwchar>

namespace {

constexpr wchar_t kMainClass[] = L"WinSentinel.Main";
constexpr UINT kAboutCommand = 0x0010;  // menu système : multiple de 16, inférieur à 0xF000
constexpr int kTabsId = 10;
constexpr int kStatusId = 11;

MainWindow* g_main = nullptr;

struct PageName {
    const wchar_t* name;
    PageId page;
};

constexpr PageName kPageNames[] = {
    {L"processus", PageId::Processes}, {L"fichier", PageId::File},        {L"run", PageId::RunKeys},  {L"services", PageId::Services},
    {L"taches", PageId::Tasks},        {L"surveillance", PageId::Monitor}, {L"rejeu", PageId::Replay}, {L"journal", PageId::Journal},
};

constexpr wchar_t kUsage[] =
    L"Usage : WinSentinelGui.exe [--page <onglet>] [--file <chemin>] [--replay <scénario.jsonl>] [--journal <journal.jsonl>]\n\n"
    L"  --page     onglet affiché : processus, fichier, run, services, taches, surveillance, rejeu, journal\n"
    L"  --file     analyse ce fichier (SHA-256 et signature)\n"
    L"  --replay   rejoue ce scénario synthétique, sans journal\n"
    L"  --journal  ouvre ce journal JSON Lines\n\n"
    L"L'onglet Processus lance l'inventaire à son premier affichage ; les autres options n'entraînent aucune\n"
    L"lecture de la machine.";

}  // namespace

bool ParseStartOptions(const std::vector<std::wstring>& args, StartOptions& options, std::wstring& error)
{
    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::wstring& option = args[i];
        if (option == L"--help" || option == L"-h" || option == L"/?") {
            error = kUsage;
            return false;
        }
        if (option != L"--page" && option != L"--file" && option != L"--replay" && option != L"--journal") {
            error = L"Option inconnue : " + option + L"\n\n" + kUsage;
            return false;
        }
        if (i + 1 >= args.size()) {
            error = L"Valeur manquante après " + option + L"\n\n" + kUsage;
            return false;
        }
        const std::wstring& value = args[++i];
        if (option == L"--page") {
            const auto found = std::find_if(std::begin(kPageNames), std::end(kPageNames),
                                            [&](const PageName& name) { return _wcsicmp(name.name, value.c_str()) == 0; });
            if (found == std::end(kPageNames)) {
                error = L"Onglet inconnu : " + value + L"\n\n" + kUsage;
                return false;
            }
            options.page = found->page;
        } else if (option == L"--file") {
            options.file = value;
        } else if (option == L"--replay") {
            options.replay = value;
        } else {
            options.journal = value;
        }
    }
    return true;
}

bool MainWindow::Create(HINSTANCE instance, int show, const StartOptions& options)
{
    g_main = this;
    ui::SetDpi(GetDpiForSystem());
    Page::RegisterWindowClass(instance);

    WNDCLASSEXW windowClass{};
    windowClass.cbSize = sizeof(windowClass);
    windowClass.lpfnWndProc = Proc;
    windowClass.hInstance = instance;
    windowClass.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    windowClass.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
    windowClass.lpszClassName = kMainClass;
    windowClass.hIcon = static_cast<HICON>(LoadImageW(instance, MAKEINTRESOURCEW(IDI_APP), IMAGE_ICON, GetSystemMetrics(SM_CXICON),
                                                      GetSystemMetrics(SM_CYICON), LR_DEFAULTCOLOR));
    windowClass.hIconSm = static_cast<HICON>(LoadImageW(instance, MAKEINTRESOURCEW(IDI_APP), IMAGE_ICON,
                                                        GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), LR_DEFAULTCOLOR));
    if (RegisterClassExW(&windowClass) == 0) {
        return false;
    }

    RECT work{};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
    const int width = std::min(ui::Scale(1360), static_cast<int>(work.right - work.left));
    const int height = std::min(ui::Scale(860), static_cast<int>(work.bottom - work.top));
    const std::wstring title = L"WinSentinel " + std::wstring(VersionNumber()) + L" — interface d'analyse";
    CreateWindowExW(WS_EX_ACCEPTFILES, kMainClass, title.c_str(), WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, CW_USEDEFAULT, CW_USEDEFAULT,
                    width, height, nullptr, nullptr, instance, this);
    if (hwnd_ == nullptr) {
        return false;
    }
    ShowWindow(hwnd_, show);
    UpdateWindow(hwnd_);

    // L'onglet Processus n'est affiché, et l'inventaire lancé, que si aucune autre page n'est demandée.
    std::optional<PageId> last;
    if (!options.file.empty()) {
        OpenInPage(PageId::File, options.file);
        last = PageId::File;
    }
    if (!options.replay.empty()) {
        OpenInPage(PageId::Replay, options.replay);
        last = PageId::Replay;
    }
    if (!options.journal.empty()) {
        OpenInPage(PageId::Journal, options.journal);
        last = PageId::Journal;
    }
    ShowPage(options.page.value_or(last.value_or(PageId::Processes)));
    return true;
}

bool MainWindow::PreTranslate(MSG& message)
{
    if (hwnd_ == nullptr) {
        return false;
    }
    if (message.message == WM_KEYDOWN) {
        const bool control = GetKeyState(VK_CONTROL) < 0;
        const bool shift = GetKeyState(VK_SHIFT) < 0;
        const int count = static_cast<int>(pages_.size());
        if (message.wParam == VK_F5 && !control) {
            if (Page* page = Current()) {
                page->Refresh();
            }
            return true;
        }
        if (control && message.wParam == VK_TAB && count > 0) {
            ShowPage(static_cast<PageId>((current_ + (shift ? count - 1 : 1)) % count));
            return true;
        }
        if (control && message.wParam >= '1' && message.wParam < static_cast<WPARAM>('1') + static_cast<WPARAM>(count)) {
            ShowPage(static_cast<PageId>(message.wParam - '1'));
            return true;
        }
    }
    return IsDialogMessageW(hwnd_, &message) != FALSE;
}

void MainWindow::ShowPage(PageId page)
{
    const int index = static_cast<int>(page);
    if (index < 0 || index >= static_cast<int>(pages_.size()) || index == current_) {
        return;
    }
    if (current_ >= 0) {
        pages_[static_cast<std::size_t>(current_)]->Activate(false);
    }
    current_ = index;
    TabCtrl_SetCurSel(tabs_, index);
    pages_[static_cast<std::size_t>(index)]->Activate(true);
}

void MainWindow::OpenInPage(PageId page, const std::wstring& path)
{
    ShowPage(page);
    const int index = static_cast<int>(page);
    if (index >= 0 && index < static_cast<int>(pages_.size())) {
        pages_[static_cast<std::size_t>(index)]->OpenPath(path);
    }
}

void MainWindow::SessionFinished()
{
    if (closing_ && !AnyBusy()) {
        DestroyWindow(hwnd_);
    }
}

LRESULT CALLBACK MainWindow::Proc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam)
{
    if (message == WM_NCCREATE) {
        auto* window = static_cast<MainWindow*>(reinterpret_cast<CREATESTRUCTW*>(lParam)->lpCreateParams);
        window->hwnd_ = hwnd;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(window));
    }
    auto* window = reinterpret_cast<MainWindow*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    return window != nullptr ? window->Handle(message, wParam, lParam) : DefWindowProcW(hwnd, message, wParam, lParam);
}

LRESULT MainWindow::Handle(UINT message, WPARAM wParam, LPARAM lParam)
{
    switch (message) {
    case WM_CREATE:
        OnCreate();
        return 0;
    case WM_SIZE:
        Layout();
        return 0;
    case WM_GETMINMAXINFO: {
        auto* info = reinterpret_cast<MINMAXINFO*>(lParam);
        info->ptMinTrackSize.x = ui::Scale(980);
        info->ptMinTrackSize.y = ui::Scale(600);
        return 0;
    }
    case WM_NOTIFY: {
        const auto* header = reinterpret_cast<const NMHDR*>(lParam);
        // TCN_SELCHANGE vaut (0U - 550) - 1 dans commctrl.h : le dépassement non signé est voulu par le SDK.
#pragma warning(suppress : 26454)
        if (header->hwndFrom == tabs_ && header->code == TCN_SELCHANGE) {
            ShowPage(static_cast<PageId>(TabCtrl_GetCurSel(tabs_)));
        }
        return 0;
    }
    case WM_COMMAND:
        // Entrée dans une zone de saisie d'une ligne : action principale de la page (Analyser, Rejouer…).
        if (LOWORD(wParam) == IDOK) {
            HWND focus = GetFocus();
            Page* page = Current();
            if (page != nullptr && focus != nullptr && IsChild(page->hwnd(), focus)) {
                wchar_t className[16] = {};
                GetClassNameW(focus, className, 16);
                if (_wcsicmp(className, L"Edit") == 0 && (GetWindowLongPtrW(focus, GWL_STYLE) & ES_MULTILINE) == 0) {
                    page->DefaultAction();
                }
            }
        }
        return 0;
    case WM_DROPFILES:
        OnDrop(reinterpret_cast<HDROP>(wParam));
        return 0;
    case WM_DPICHANGED:
        OnDpiChanged(HIWORD(wParam), *reinterpret_cast<const RECT*>(lParam));
        return 0;
    case WM_SYSCOMMAND:
        if ((wParam & 0xFFF0) == kAboutCommand) {
            ShowAbout();
            return 0;
        }
        break;
    case WM_CLOSE:
        OnClose();
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    default:
        break;
    }
    return DefWindowProcW(hwnd_, message, wParam, lParam);
}

void MainWindow::OnCreate()
{
    const UINT dpi = GetDpiForWindow(hwnd_);
    if (dpi != 0 && dpi != ui::Dpi()) {
        ui::SetDpi(dpi);
    }
    HINSTANCE instance = GetModuleHandleW(nullptr);
    tabs_ = CreateWindowExW(0, WC_TABCONTROLW, L"", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | WS_TABSTOP | TCS_HOTTRACK, 0, 0, 0, 0,
                            hwnd_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kTabsId)), instance, nullptr);
    status_ = CreateWindowExW(0, STATUSCLASSNAMEW, nullptr, WS_CHILD | WS_VISIBLE | SBARS_SIZEGRIP, 0, 0, 0, 0, hwnd_,
                              reinterpret_cast<HMENU>(static_cast<INT_PTR>(kStatusId)), instance, nullptr);
    SendMessageW(tabs_, WM_SETFONT, reinterpret_cast<WPARAM>(ui::UiFont()), FALSE);
    SendMessageW(status_, WM_SETFONT, reinterpret_cast<WPARAM>(ui::UiFont()), FALSE);
    ui::SetStatusBar(status_);

    // Même ordre que PageId.
    pages_.push_back(MakeProcessPage());
    pages_.push_back(MakeFilePage());
    pages_.push_back(MakeRunKeysPage());
    pages_.push_back(MakeServicesPage());
    pages_.push_back(MakeTasksPage());
    pages_.push_back(MakeMonitorPage());
    pages_.push_back(MakeReplayPage());
    pages_.push_back(MakeJournalPage());
    for (std::size_t i = 0; i < pages_.size(); ++i) {
        TCITEMW item{};
        item.mask = TCIF_TEXT;
        item.pszText = const_cast<wchar_t*>(pages_[i]->title().c_str());
        TabCtrl_InsertItem(tabs_, static_cast<int>(i), &item);
        pages_[i]->Create(hwnd_);
    }

    HMENU system = GetSystemMenu(hwnd_, FALSE);
    AppendMenuW(system, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(system, MF_STRING, kAboutCommand, L"À propos de WinSentinel…");

    Layout();
    ui::ShowSessionStatus(L"Aucune surveillance en cours");
}

void MainWindow::Layout()
{
    if (tabs_ == nullptr || status_ == nullptr) {
        return;
    }
    RECT client{};
    GetClientRect(hwnd_, &client);
    SendMessageW(status_, WM_SIZE, 0, 0);
    RECT statusRect{};
    GetWindowRect(status_, &statusRect);
    const int statusHeight = statusRect.bottom - statusRect.top;
    int parts[2] = {std::max(static_cast<int>(client.right) - ui::Scale(380), ui::Scale(240)), -1};
    SendMessageW(status_, SB_SETPARTS, 2, reinterpret_cast<LPARAM>(parts));

    const int m = ui::Scale(6);
    RECT tabRect{m, m, client.right - m, client.bottom - statusHeight - m / 2};
    ui::Place(tabs_, tabRect.left, tabRect.top, tabRect.right - tabRect.left, tabRect.bottom - tabRect.top);
    RECT display = tabRect;
    TabCtrl_AdjustRect(tabs_, FALSE, &display);
    for (const auto& page : pages_) {
        SetWindowPos(page->hwnd(), HWND_TOP, display.left, display.top, std::max(0L, display.right - display.left),
                     std::max(0L, display.bottom - display.top), SWP_NOACTIVATE);
    }
}

void MainWindow::OnDpiChanged(UINT dpi, const RECT& suggested)
{
    ui::SetDpi(dpi);
    ui::ApplyFonts(hwnd_);
    for (const auto& page : pages_) {
        page->OnDpiChanged();
    }
    SetWindowPos(hwnd_, nullptr, suggested.left, suggested.top, suggested.right - suggested.left, suggested.bottom - suggested.top,
                 SWP_NOZORDER | SWP_NOACTIVATE);
    Layout();
}

void MainWindow::OnClose()
{
    if (!AnyBusy()) {
        DestroyWindow(hwnd_);
        return;
    }
    if (closing_) {
        return;  // déjà en attente de la fin de session
    }
    if (!ui::Confirm(hwnd_, L"Une surveillance ou un rejeu est en cours.\n\n"
                            L"L'arrêter et quitter ? La fin du cycle en cours, le bilan et la fin de session seront "
                            L"écrits dans les journaux demandés avant la fermeture.")) {
        return;
    }
    closing_ = true;
    for (const auto& page : pages_) {
        if (page->Busy()) {
            page->RequestStop();
        }
    }
    ui::ShowStatus(L"Fermeture : fin de la session en cours, puis bilan dans les journaux…");
}

void MainWindow::OnDrop(HDROP drop)
{
    const UINT length = DragQueryFileW(drop, 0, nullptr, 0);
    std::wstring path(static_cast<std::size_t>(length) + 1, L'\0');
    const UINT copied = DragQueryFileW(drop, 0, path.data(), length + 1);
    DragFinish(drop);
    if (copied == 0) {
        return;
    }
    path.resize(copied);
    Page* page = Current();
    if (page != nullptr && page->AcceptsFiles()) {
        page->OpenPath(path);
    } else {
        OpenInPage(PageId::File, path);
    }
}

void MainWindow::ShowAbout()
{
    const std::wstring text =
        L"WinSentinel " + std::wstring(VersionNumber()) + L" — interface graphique\n" + BuildText() +
        L"\n\n"
        L"Inventaire des processus, empreintes SHA-256 et signatures Authenticode, clés Run et RunOnce, services, "
        L"tâches planifiées ; surveillance avec les règles R1, R2 et R3 ; rejeu de scénarios synthétiques ; lecture "
        L"et export des journaux.\n\n"
        L"Lecture seule : l'interface n'écrit que les journaux demandés (JSON en ajout, journal Windows) et les "
        L"exports, sans jamais écraser un fichier. Mêmes collecteurs, mêmes règles et mêmes journaux que l'agent "
        L"WinSentinel.exe.\n\n"
        L"Raccourcis : F5 actualiser ; Ctrl+Tab onglet suivant ; Ctrl+1 à Ctrl+8 onglet ; Ctrl+C copier les lignes "
        L"sélectionnées ; Entrée dans une zone de saisie : action de la page.\n\n"
        L"Projet 1 du module CyberOps — TEK-UP.";
    MSGBOXPARAMSW box{};
    box.cbSize = sizeof(box);
    box.hwndOwner = hwnd_;
    box.hInstance = GetModuleHandleW(nullptr);
    box.lpszText = text.c_str();
    box.lpszCaption = L"À propos de WinSentinel";
    box.dwStyle = MB_OK | MB_USERICON;
    box.lpszIcon = MAKEINTRESOURCEW(IDI_APP);
    MessageBoxIndirectW(&box);
}

Page* MainWindow::Current() const
{
    return current_ >= 0 && current_ < static_cast<int>(pages_.size()) ? pages_[static_cast<std::size_t>(current_)].get() : nullptr;
}

bool MainWindow::AnyBusy() const
{
    return std::any_of(pages_.begin(), pages_.end(), [](const std::unique_ptr<Page>& page) { return page->Busy(); });
}

namespace app {

void ShowPage(PageId page)
{
    if (g_main != nullptr) {
        g_main->ShowPage(page);
    }
}

void OpenInPage(PageId page, const std::wstring& path)
{
    if (g_main != nullptr) {
        g_main->OpenInPage(page, path);
    }
}

void SessionFinished()
{
    if (g_main != nullptr) {
        g_main->SessionFinished();
    }
}

bool Closing()
{
    return g_main != nullptr && g_main->closing();
}

}  // namespace app
