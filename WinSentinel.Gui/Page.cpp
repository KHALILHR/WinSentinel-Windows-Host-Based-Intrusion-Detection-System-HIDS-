#include "Pages.h"

namespace {

constexpr wchar_t kPageClass[] = L"WinSentinel.Page";

}  // namespace

void Page::RegisterWindowClass(HINSTANCE instance)
{
    WNDCLASSEXW windowClass{};
    windowClass.cbSize = sizeof(windowClass);
    windowClass.lpfnWndProc = Proc;
    windowClass.hInstance = instance;
    windowClass.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    windowClass.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
    windowClass.lpszClassName = kPageClass;
    RegisterClassExW(&windowClass);
}

bool Page::Create(HWND parent)
{
    // WS_EX_CONTROLPARENT : la touche Tab parcourt aussi les contrôles de la page.
    CreateWindowExW(WS_EX_CONTROLPARENT, kPageClass, title_.c_str(), WS_CHILD | WS_CLIPCHILDREN | WS_CLIPSIBLINGS, 0, 0, 0, 0,
                    parent, nullptr, GetModuleHandleW(nullptr), this);
    return hwnd_ != nullptr;
}

void Page::Activate(bool active)
{
    active_ = active;
    ShowWindow(hwnd_, active ? SW_SHOW : SW_HIDE);
    if (!active) {
        return;
    }
    ui::ShowStatus(status_);
    if (!shown_) {
        shown_ = true;
        OnFirstShow();
    }
}

void Page::SetStatus(std::wstring text)
{
    status_ = std::move(text);
    if (active_) {
        ui::ShowStatus(status_);
    }
}

LRESULT CALLBACK Page::Proc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam)
{
    if (message == WM_NCCREATE) {
        auto* page = static_cast<Page*>(reinterpret_cast<CREATESTRUCTW*>(lParam)->lpCreateParams);
        page->hwnd_ = hwnd;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(page));
    }
    auto* page = reinterpret_cast<Page*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (page == nullptr) {
        return DefWindowProcW(hwnd, message, wParam, lParam);
    }

    switch (message) {
    case WM_CREATE:
        page->OnCreate();
        return 0;
    case WM_SIZE:
        page->OnLayout(LOWORD(lParam), HIWORD(lParam));
        return 0;
    case WM_COMMAND:
        page->OnCommand(LOWORD(wParam), HIWORD(wParam));
        return 0;
    case WM_NOTIFY: {
        LRESULT result = 0;
        if (page->OnNotify(reinterpret_cast<const NMHDR*>(lParam), result)) {
            return result;
        }
        break;
    }
    case WM_TIMER:
        page->OnTimer(wParam);
        return 0;
    case WM_CTLCOLORSTATIC: {
        // Libellés, cases à cocher et panneaux en lecture seule sur le fond blanc de la page.
        HDC dc = reinterpret_cast<HDC>(wParam);
        const COLORREF color = page->LabelColor(reinterpret_cast<HWND>(lParam));
        if (color != CLR_INVALID) {
            SetTextColor(dc, color);
        }
        SetBkColor(dc, GetSysColor(COLOR_WINDOW));
        return reinterpret_cast<LRESULT>(GetSysColorBrush(COLOR_WINDOW));
    }
    case ui::kMsgResult:
        page->OnResult(ui::Receive(lParam));
        return 0;
    case ui::kMsgSession:
        page->OnSession(ui::Receive(lParam));
        return 0;
    case WM_NCDESTROY:
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        page->hwnd_ = nullptr;
        break;
    default:
        break;
    }
    return DefWindowProcW(hwnd, message, wParam, lParam);
}
