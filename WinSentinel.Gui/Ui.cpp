#include "Ui.h"

#include "Text.h"

#include <commctrl.h>
#include <commdlg.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <vector>

namespace ui {

namespace {

UINT g_dpi = 96;
HFONT g_uiFont = nullptr;
HFONT g_boldFont = nullptr;
HFONT g_monoFont = nullptr;
std::vector<HFONT> g_retiredFonts;  // polices remplacées, libérées une fois les contrôles mis à jour
HWND g_statusBar = nullptr;

// Propriété de fenêtre qui désigne la police d'un contrôle : absente = police de l'interface.
constexpr wchar_t kFontProperty[] = L"WinSentinel.Font";
constexpr std::uintptr_t kFontBold = 1;
constexpr std::uintptr_t kFontMono = 2;

// Au-delà, le début d'un panneau de texte est retiré de l'affichage (les journaux restent complets).
constexpr int kMaxPaneChars = 1'000'000;

HFONT FontFor(HWND control)
{
    switch (reinterpret_cast<std::uintptr_t>(GetPropW(control, kFontProperty))) {
    case kFontBold: return g_boldFont;
    case kFontMono: return g_monoFont;
    default: return g_uiFont;
    }
}

HWND Create(DWORD exStyle, const wchar_t* className, const std::wstring& text, DWORD style, HWND parent, int id,
            std::uintptr_t font = 0)
{
    HWND control = CreateWindowExW(exStyle, className, text.c_str(), WS_CHILD | WS_VISIBLE | style, 0, 0, 0, 0, parent,
                                   reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), GetModuleHandleW(nullptr), nullptr);
    if (control != nullptr) {
        if (font != 0) {
            SetPropW(control, kFontProperty, reinterpret_cast<HANDLE>(font));
        }
        SendMessageW(control, WM_SETFONT, reinterpret_cast<WPARAM>(FontFor(control)), FALSE);
    }
    return control;
}

std::wstring CrLfImpl(const std::wstring& text)
{
    std::wstring result;
    result.reserve(text.size() + text.size() / 16);
    for (std::size_t i = 0; i < text.size(); ++i) {
        if (text[i] == L'\n' && (i == 0 || text[i - 1] != L'\r')) {
            result += L'\r';
        }
        result += text[i];
    }
    return result;
}

BOOL CALLBACK ApplyFont(HWND control, LPARAM)
{
    SendMessageW(control, WM_SETFONT, reinterpret_cast<WPARAM>(FontFor(control)), FALSE);
    InvalidateRect(control, nullptr, TRUE);
    return TRUE;
}

void InitialDirectory(const std::wstring& initial, std::wstring& directory, std::vector<wchar_t>& buffer)
{
    const std::size_t slash = initial.find_last_of(L"\\/");
    if (slash != std::wstring::npos) {
        directory = initial.substr(0, slash);
        const std::wstring name = initial.substr(slash + 1);
        std::copy(name.begin(), name.end(), buffer.begin());
    } else {
        std::copy(initial.begin(), initial.end(), buffer.begin());
    }
}

}  // namespace

void SetDpi(UINT dpi)
{
    g_dpi = dpi != 0 ? dpi : 96;

    NONCLIENTMETRICSW metrics{};
    metrics.cbSize = sizeof(metrics);
    LOGFONTW base{};
    if (SystemParametersInfoForDpi(SPI_GETNONCLIENTMETRICS, sizeof(metrics), &metrics, 0, g_dpi)) {
        base = metrics.lfMessageFont;
    } else {
        base.lfHeight = -MulDiv(9, static_cast<int>(g_dpi), 72);
        base.lfCharSet = DEFAULT_CHARSET;
        wcscpy_s(base.lfFaceName, L"Segoe UI");
    }
    LOGFONTW bold = base;
    bold.lfWeight = FW_SEMIBOLD;
    LOGFONTW mono{};
    mono.lfHeight = -MulDiv(9, static_cast<int>(g_dpi), 72);
    mono.lfCharSet = DEFAULT_CHARSET;
    mono.lfQuality = CLEARTYPE_QUALITY;
    mono.lfPitchAndFamily = FIXED_PITCH | FF_MODERN;
    wcscpy_s(mono.lfFaceName, L"Consolas");

    for (HFONT font : {g_uiFont, g_boldFont, g_monoFont}) {
        if (font != nullptr) {
            g_retiredFonts.push_back(font);
        }
    }
    g_uiFont = CreateFontIndirectW(&base);
    g_boldFont = CreateFontIndirectW(&bold);
    g_monoFont = CreateFontIndirectW(&mono);
}

UINT Dpi()
{
    return g_dpi;
}

int Scale(int pixels)
{
    return MulDiv(pixels, static_cast<int>(g_dpi), 96);
}

HFONT UiFont()
{
    return g_uiFont;
}

HFONT BoldFont()
{
    return g_boldFont;
}

HFONT MonoFont()
{
    return g_monoFont;
}

void ApplyFonts(HWND root)
{
    EnumChildWindows(root, ApplyFont, 0);
    for (HFONT font : g_retiredFonts) {
        DeleteObject(font);
    }
    g_retiredFonts.clear();
}

HWND Label(HWND parent, const std::wstring& text, int id)
{
    return Create(0, L"STATIC", text, SS_LEFT | SS_CENTERIMAGE | SS_NOPREFIX | SS_ENDELLIPSIS, parent, id);
}

HWND BoldLabel(HWND parent, const std::wstring& text, int id)
{
    return Create(0, L"STATIC", text, SS_LEFT | SS_CENTERIMAGE | SS_NOPREFIX | SS_ENDELLIPSIS, parent, id, kFontBold);
}

HWND Button(HWND parent, const std::wstring& text, int id)
{
    return Create(0, L"BUTTON", text, BS_PUSHBUTTON | WS_TABSTOP, parent, id);
}

HWND CheckBox(HWND parent, const std::wstring& text, int id, bool checked)
{
    HWND box = Create(0, L"BUTTON", text, BS_AUTOCHECKBOX | WS_TABSTOP, parent, id);
    SendMessageW(box, BM_SETCHECK, checked ? BST_CHECKED : BST_UNCHECKED, 0);
    return box;
}

HWND Edit(HWND parent, int id, const std::wstring& text)
{
    return Create(WS_EX_CLIENTEDGE, L"EDIT", text, ES_AUTOHSCROLL | WS_TABSTOP, parent, id);
}

HWND TextPane(HWND parent, int id)
{
    HWND pane = Create(WS_EX_CLIENTEDGE, L"EDIT", L"",
                       ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | ES_AUTOHSCROLL | WS_VSCROLL | WS_HSCROLL | WS_TABSTOP,
                       parent, id, kFontMono);
    SendMessageW(pane, EM_SETLIMITTEXT, 0, 0);
    return pane;
}

void Place(HWND control, int x, int y, int width, int height)
{
    SetWindowPos(control, nullptr, x, y, std::max(width, 0), std::max(height, 0), SWP_NOZORDER | SWP_NOACTIVATE);
}

int TextWidth(HWND control, const std::wstring& text)
{
    HDC dc = GetDC(control);
    if (dc == nullptr) {
        return Scale(8) * static_cast<int>(text.size());
    }
    HGDIOBJ previous = SelectObject(dc, FontFor(control));
    SIZE size{};
    GetTextExtentPoint32W(dc, text.c_str(), static_cast<int>(text.size()), &size);
    SelectObject(dc, previous);
    ReleaseDC(control, dc);
    return size.cx;
}

int FitWidth(HWND control)
{
    const int text = TextWidth(control, Text(control));
    wchar_t className[16] = {};
    GetClassNameW(control, className, 16);
    if (_wcsicmp(className, L"BUTTON") != 0) {
        return text + Scale(6);
    }
    const LONG_PTR type = GetWindowLongPtrW(control, GWL_STYLE) & BS_TYPEMASK;
    if (type == BS_AUTOCHECKBOX || type == BS_CHECKBOX) {
        return text + GetSystemMetricsForDpi(SM_CXMENUCHECK, Dpi()) + Scale(10);
    }
    return std::max(text + Scale(24), Scale(88));
}

std::wstring CrLf(const std::wstring& text)
{
    return CrLfImpl(text);
}

std::wstring Text(HWND control)
{
    const int length = GetWindowTextLengthW(control);
    std::wstring text(static_cast<std::size_t>(length) + 1, L'\0');
    const int copied = GetWindowTextW(control, text.data(), length + 1);
    text.resize(static_cast<std::size_t>(std::max(copied, 0)));
    return text;
}

void SetText(HWND control, const std::wstring& text)
{
    SetWindowTextW(control, CrLfImpl(text).c_str());
}

void AppendText(HWND pane, const std::wstring& text)
{
    const int length = GetWindowTextLengthW(pane);
    if (length > kMaxPaneChars) {
        const LRESULT line = SendMessageW(pane, EM_LINEFROMCHAR, static_cast<WPARAM>(length / 3), 0);
        const LRESULT cut = SendMessageW(pane, EM_LINEINDEX, static_cast<WPARAM>(line + 1), 0);
        SendMessageW(pane, EM_SETSEL, 0, cut);
        SendMessageW(pane, EM_REPLACESEL, FALSE,
                     reinterpret_cast<LPARAM>(L"[…] Début du texte retiré de l'affichage ; les journaux demandés restent complets.\r\n"));
    }
    const int end = GetWindowTextLengthW(pane);
    SendMessageW(pane, EM_SETSEL, static_cast<WPARAM>(end), end);
    SendMessageW(pane, EM_REPLACESEL, FALSE, reinterpret_cast<LPARAM>(CrLfImpl(text).c_str()));
    SendMessageW(pane, EM_SCROLLCARET, 0, 0);
}

bool Checked(HWND control)
{
    return SendMessageW(control, BM_GETCHECK, 0, 0) == BST_CHECKED;
}

void Flow::Add(HWND control, int width, int gapAfter)
{
    Place(control, x_, y_, width, height_);
    x_ += width + (gapAfter < 0 ? Scale(6) : gapAfter);
}

std::optional<std::wstring> AskOpenFile(HWND owner, const wchar_t* filter, const std::wstring& initial)
{
    std::vector<wchar_t> buffer(32'768, L'\0');
    std::wstring directory;
    InitialDirectory(initial, directory, buffer);
    OPENFILENAMEW dialog{};
    dialog.lStructSize = sizeof(dialog);
    dialog.hwndOwner = owner;
    dialog.lpstrFilter = filter;
    dialog.lpstrFile = buffer.data();
    dialog.nMaxFile = static_cast<DWORD>(buffer.size());
    dialog.lpstrInitialDir = directory.empty() ? nullptr : directory.c_str();
    dialog.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_HIDEREADONLY | OFN_NOCHANGEDIR | OFN_EXPLORER | OFN_DONTADDTORECENT;
    if (!GetOpenFileNameW(&dialog)) {
        return std::nullopt;
    }
    return std::wstring(buffer.data());
}

std::optional<std::wstring> AskSaveFile(HWND owner, const wchar_t* filter, const wchar_t* extension, const std::wstring& initial)
{
    std::vector<wchar_t> buffer(32'768, L'\0');
    std::wstring directory;
    InitialDirectory(initial, directory, buffer);
    OPENFILENAMEW dialog{};
    dialog.lStructSize = sizeof(dialog);
    dialog.hwndOwner = owner;
    dialog.lpstrFilter = filter;
    dialog.lpstrFile = buffer.data();
    dialog.nMaxFile = static_cast<DWORD>(buffer.size());
    dialog.lpstrInitialDir = directory.empty() ? nullptr : directory.c_str();
    dialog.lpstrDefExt = extension;
    dialog.Flags = OFN_PATHMUSTEXIST | OFN_HIDEREADONLY | OFN_NOCHANGEDIR | OFN_EXPLORER | OFN_NOREADONLYRETURN | OFN_DONTADDTORECENT;
    if (!GetSaveFileNameW(&dialog)) {
        return std::nullopt;
    }
    return std::wstring(buffer.data());
}

void ShowError(HWND owner, const std::wstring& text)
{
    MessageBoxW(owner, text.c_str(), L"WinSentinel", MB_OK | MB_ICONERROR);
}

void ShowInfo(HWND owner, const std::wstring& text)
{
    MessageBoxW(owner, text.c_str(), L"WinSentinel", MB_OK | MB_ICONINFORMATION);
}

bool Confirm(HWND owner, const std::wstring& text)
{
    return MessageBoxW(owner, text.c_str(), L"WinSentinel", MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) == IDYES;
}

bool CopyText(HWND owner, const std::wstring& text)
{
    if (!OpenClipboard(owner)) {
        return false;
    }
    bool done = false;
    EmptyClipboard();
    const std::size_t bytes = (text.size() + 1) * sizeof(wchar_t);
    HGLOBAL memory = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (memory != nullptr) {
        if (void* target = GlobalLock(memory)) {
            std::memcpy(target, text.c_str(), bytes);
            GlobalUnlock(memory);
            done = SetClipboardData(CF_UNICODETEXT, memory) != nullptr;
        }
        if (!done) {
            GlobalFree(memory);
        }
    }
    CloseClipboard();
    return done;
}

void SetStatusBar(HWND statusBar)
{
    g_statusBar = statusBar;
}

void ShowStatus(const std::wstring& text)
{
    if (g_statusBar != nullptr) {
        SendMessageW(g_statusBar, SB_SETTEXTW, 0, reinterpret_cast<LPARAM>(text.c_str()));
    }
}

void ShowSessionStatus(const std::wstring& text)
{
    if (g_statusBar != nullptr) {
        SendMessageW(g_statusBar, SB_SETTEXTW, 1, reinterpret_cast<LPARAM>(text.c_str()));
    }
}

bool Post(HWND target, UINT message, std::unique_ptr<Posted> payload)
{
    if (!PostMessageW(target, message, 0, reinterpret_cast<LPARAM>(payload.get()))) {
        return false;  // fenêtre détruite : le résultat est libéré ici
    }
    payload.release();  // repris par Receive
    return true;
}

std::unique_ptr<Posted> Receive(LPARAM lParam)
{
    return std::unique_ptr<Posted>(reinterpret_cast<Posted*>(lParam));
}

std::wstring ExceptionText(const std::exception& error)
{
    const char* what = error.what();
    if (std::optional<std::wstring> wide = Utf8ToWide(what)) {
        return *wide;
    }
    const int length = MultiByteToWideChar(CP_ACP, 0, what, -1, nullptr, 0);
    std::wstring text(static_cast<std::size_t>(std::max(length, 1)), L'\0');
    MultiByteToWideChar(CP_ACP, 0, what, -1, text.data(), length);
    text.resize(std::wcslen(text.c_str()));
    return text;
}

std::wstring ExecutableDirectory()
{
    std::wstring path(MAX_PATH, L'\0');
    for (;;) {
        const DWORD length = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
        if (length == 0) {
            return L".";
        }
        if (length < path.size()) {
            path.resize(length);
            break;
        }
        path.resize(path.size() * 2);
    }
    const std::size_t slash = path.find_last_of(L'\\');
    return slash == std::wstring::npos ? L"." : path.substr(0, slash);
}

}  // namespace ui
