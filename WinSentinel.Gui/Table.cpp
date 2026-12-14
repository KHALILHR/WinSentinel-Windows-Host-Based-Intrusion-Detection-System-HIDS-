#include "Table.h"

#include "Text.h"
#include "Ui.h"

#include <uxtheme.h>

#include <algorithm>
#include <cwchar>
#include <utility>

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "uxtheme.lib")

namespace {

constexpr UINT kMenuCopy = 1;
constexpr UINT kMenuCopyDetail = 2;
constexpr UINT kMenuSelectAll = 3;

// Couleurs d'une teinte ; faux pour la teinte normale (couleurs du système).
bool ToneColors(RowTone tone, COLORREF& text, COLORREF& back)
{
    text = CLR_DEFAULT;
    back = CLR_DEFAULT;
    switch (tone) {
    case RowTone::Normal: return false;
    case RowTone::Muted: text = RGB(112, 112, 112); return true;
    case RowTone::Info: back = RGB(228, 238, 252); return true;
    case RowTone::Warning: back = RGB(255, 240, 200); return true;
    case RowTone::Danger: back = RGB(252, 220, 220); return true;
    case RowTone::Critical:
        text = RGB(128, 0, 18);
        back = RGB(246, 196, 202);
        return true;
    }
    return false;
}

std::wstring JoinCells(const std::vector<std::wstring>& cells)
{
    std::wstring line;
    for (std::size_t i = 0; i < cells.size(); ++i) {
        line += (i == 0 ? L"" : L"\t") + cells[i];
    }
    return line;
}

}  // namespace

void Table::Create(HWND parent, int id, std::vector<ColumnSpec> columns)
{
    columns_ = std::move(columns);
    hwnd_ = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
                            WS_CHILD | WS_VISIBLE | WS_TABSTOP | LVS_REPORT | LVS_OWNERDATA | LVS_SHOWSELALWAYS, 0, 0, 0, 0,
                            parent, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), GetModuleHandleW(nullptr), nullptr);
    if (hwnd_ == nullptr) {
        return;
    }
    ListView_SetExtendedListViewStyle(hwnd_, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_LABELTIP | LVS_EX_HEADERDRAGDROP);
    SetWindowTheme(hwnd_, L"Explorer", nullptr);
    SendMessageW(hwnd_, WM_SETFONT, reinterpret_cast<WPARAM>(ui::UiFont()), FALSE);
    for (std::size_t i = 0; i < columns_.size(); ++i) {
        LVCOLUMNW column{};
        column.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_FMT | LVCF_SUBITEM;
        column.fmt = columns_[i].numeric && i > 0 ? LVCFMT_RIGHT : LVCFMT_LEFT;
        column.cx = ui::Scale(columns_[i].width);
        column.pszText = const_cast<wchar_t*>(columns_[i].title);
        column.iSubItem = static_cast<int>(i);
        ListView_InsertColumn(hwnd_, static_cast<int>(i), &column);
    }
}

void Table::SetRows(std::vector<TableRow> rows)
{
    rows_ = std::move(rows);
    Rebuild();
}

void Table::AddRow(TableRow row)
{
    rows_.push_back(std::move(row));
    if (!RowMatches(rows_.back(), filter_)) {
        return;
    }
    if (sortColumn_ >= 0) {
        Rebuild();
        return;
    }
    visible_.push_back(rows_.size() - 1);
    const int last = static_cast<int>(visible_.size()) - 1;
    ListView_SetItemCountEx(hwnd_, static_cast<int>(visible_.size()), LVSICF_NOSCROLL);
    ListView_EnsureVisible(hwnd_, last, FALSE);
}

void Table::Clear()
{
    rows_.clear();
    Rebuild();
}

void Table::SetFilter(const std::wstring& filter)
{
    filter_ = filter;
    Rebuild();
}

void Table::SelectLast()
{
    if (visible_.empty()) {
        return;
    }
    const int last = static_cast<int>(visible_.size()) - 1;
    ListView_SetItemState(hwnd_, -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
    ListView_SetItemState(hwnd_, last, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
    ListView_EnsureVisible(hwnd_, last, FALSE);
    if (onSelectionChanged) {
        onSelectionChanged();
    }
}

const TableRow* Table::Selected() const
{
    int index = ListView_GetNextItem(hwnd_, -1, LVNI_FOCUSED | LVNI_SELECTED);
    if (index < 0) {
        index = ListView_GetNextItem(hwnd_, -1, LVNI_SELECTED);
    }
    if (index < 0 || static_cast<std::size_t>(index) >= visible_.size()) {
        return nullptr;
    }
    return &rows_[visible_[static_cast<std::size_t>(index)]];
}

std::wstring Table::CountText() const
{
    if (visible_.size() == rows_.size()) {
        return std::to_wstring(rows_.size()) + (rows_.size() > 1 ? L" lignes" : L" ligne");
    }
    return std::to_wstring(visible_.size()) + L" / " + std::to_wstring(rows_.size()) + L" lignes";
}

void Table::Rescale()
{
    for (std::size_t i = 0; i < columns_.size(); ++i) {
        ListView_SetColumnWidth(hwnd_, static_cast<int>(i), ui::Scale(columns_[i].width));
    }
}

void Table::Rebuild()
{
    visible_.clear();
    for (std::size_t i = 0; i < rows_.size(); ++i) {
        if (RowMatches(rows_[i], filter_)) {
            visible_.push_back(i);
        }
    }
    SortVisible();
    ListView_SetItemState(hwnd_, -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
    ListView_SetItemCountEx(hwnd_, static_cast<int>(visible_.size()), 0);
    InvalidateRect(hwnd_, nullptr, TRUE);
    UpdateSortArrows();
    if (onSelectionChanged) {
        onSelectionChanged();
    }
}

void Table::SortVisible()
{
    if (sortColumn_ < 0 || static_cast<std::size_t>(sortColumn_) >= columns_.size()) {
        return;  // ordre de lecture
    }
    const std::size_t column = static_cast<std::size_t>(sortColumn_);
    const bool numeric = columns_[column].numeric;
    std::stable_sort(visible_.begin(), visible_.end(), [&](std::size_t a, std::size_t b) {
        static const std::wstring empty;
        const std::wstring& x = column < rows_[a].cells.size() ? rows_[a].cells[column] : empty;
        const std::wstring& y = column < rows_[b].cells.size() ? rows_[b].cells[column] : empty;
        const int order = CompareCells(x, y, numeric);
        return ascending_ ? order < 0 : order > 0;
    });
}

void Table::UpdateSortArrows()
{
    HWND header = ListView_GetHeader(hwnd_);
    for (std::size_t i = 0; i < columns_.size(); ++i) {
        HDITEMW item{};
        item.mask = HDI_FORMAT;
        if (!Header_GetItem(header, static_cast<int>(i), &item)) {
            continue;
        }
        item.fmt &= ~(HDF_SORTUP | HDF_SORTDOWN);
        if (static_cast<int>(i) == sortColumn_) {
            item.fmt |= ascending_ ? HDF_SORTUP : HDF_SORTDOWN;
        }
        Header_SetItem(header, static_cast<int>(i), &item);
    }
}

std::vector<std::size_t> Table::SelectedRows() const
{
    std::vector<std::size_t> selected;
    for (int index = ListView_GetNextItem(hwnd_, -1, LVNI_SELECTED); index >= 0;
         index = ListView_GetNextItem(hwnd_, index, LVNI_SELECTED)) {
        if (static_cast<std::size_t>(index) < visible_.size()) {
            selected.push_back(visible_[static_cast<std::size_t>(index)]);
        }
    }
    return selected;
}

void Table::CopySelection() const
{
    const std::vector<std::size_t> selected = SelectedRows();
    if (selected.empty()) {
        return;
    }
    std::vector<std::wstring> titles;
    for (const ColumnSpec& column : columns_) {
        titles.emplace_back(column.title);
    }
    std::wstring text = JoinCells(titles) + L"\r\n";
    for (const std::size_t row : selected) {
        text += JoinCells(rows_[row].cells) + L"\r\n";
    }
    ui::CopyText(hwnd_, text);
}

void Table::ShowMenu()
{
    HMENU menu = CreatePopupMenu();
    if (menu == nullptr) {
        return;
    }
    const UINT selection = Selected() != nullptr ? MF_ENABLED : MF_GRAYED;
    AppendMenuW(menu, MF_STRING | selection, kMenuCopy, L"Copier la sélection\tCtrl+C");
    AppendMenuW(menu, MF_STRING | selection, kMenuCopyDetail, L"Copier le détail de la ligne");
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, kMenuSelectAll, L"Tout sélectionner\tCtrl+A");
    POINT point{};
    GetCursorPos(&point);
    const UINT command = static_cast<UINT>(
        TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY, point.x, point.y, 0, GetParent(hwnd_), nullptr));
    DestroyMenu(menu);
    switch (command) {
    case kMenuCopy: CopySelection(); break;
    case kMenuCopyDetail:
        if (const TableRow* row = Selected()) {
            ui::CopyText(hwnd_, ui::CrLf(row->detail));
        }
        break;
    case kMenuSelectAll: ListView_SetItemState(hwnd_, -1, LVIS_SELECTED, LVIS_SELECTED); break;
    default: break;
    }
}

bool Table::HandleNotify(const NMHDR* header, LRESULT& result)
{
    if (hwnd_ == nullptr || header->hwndFrom != hwnd_) {
        return false;
    }
    result = 0;
    NMHDR* mutableHeader = const_cast<NMHDR*>(header);
    switch (header->code) {
    case LVN_GETDISPINFOW: {
        auto* info = reinterpret_cast<NMLVDISPINFOW*>(mutableHeader);
        const int item = info->item.iItem;
        const int sub = info->item.iSubItem;
        if ((info->item.mask & LVIF_TEXT) != 0 && info->item.cchTextMax > 0 && item >= 0 &&
            static_cast<std::size_t>(item) < visible_.size()) {
            const TableRow& row = rows_[visible_[static_cast<std::size_t>(item)]];
            const std::wstring cell = sub >= 0 && static_cast<std::size_t>(sub) < row.cells.size() ? row.cells[static_cast<std::size_t>(sub)]
                                                                                                    : std::wstring();
            // Copie dans le tampon de la ListView ; une cellule trop longue est tronquée à l'affichage
            // seulement, le panneau de détail garde le texte entier.
            const std::size_t room = static_cast<std::size_t>(info->item.cchTextMax) - 1;
            if (cell.size() <= room) {
                wcsncpy_s(info->item.pszText, static_cast<std::size_t>(info->item.cchTextMax), cell.c_str(), _TRUNCATE);
            } else {
                const std::wstring shortened = cell.substr(0, room > 0 ? room - 1 : 0) + L"…";
                wcsncpy_s(info->item.pszText, static_cast<std::size_t>(info->item.cchTextMax), shortened.c_str(), _TRUNCATE);
            }
        }
        return true;
    }
    case LVN_ODFINDITEMW: {
        // Recherche au clavier : premières lettres de la première colonne.
        auto* find = reinterpret_cast<NMLVFINDITEMW*>(mutableHeader);
        result = -1;
        if ((find->lvfi.flags & (LVFI_STRING | LVFI_PARTIAL)) != 0 && find->lvfi.psz != nullptr && !visible_.empty()) {
            const std::wstring prefix = FoldCaseForComparison(find->lvfi.psz);
            const std::size_t count = visible_.size();
            const std::size_t start = find->iStart >= 0 ? static_cast<std::size_t>(find->iStart) % count : 0;
            for (std::size_t k = 0; k < count; ++k) {
                const std::size_t index = (start + k) % count;
                const TableRow& row = rows_[visible_[index]];
                if (!row.cells.empty() && FoldCaseForComparison(row.cells[0]).rfind(prefix, 0) == 0) {
                    result = static_cast<LRESULT>(index);
                    break;
                }
            }
        }
        return true;
    }
    case NM_CUSTOMDRAW: {
        auto* draw = reinterpret_cast<NMLVCUSTOMDRAW*>(mutableHeader);
        if (draw->nmcd.dwDrawStage == CDDS_PREPAINT) {
            result = CDRF_NOTIFYITEMDRAW;
        } else if (draw->nmcd.dwDrawStage == CDDS_ITEMPREPAINT) {
            result = CDRF_DODEFAULT;
            const std::size_t item = static_cast<std::size_t>(draw->nmcd.dwItemSpec);
            if (item < visible_.size()) {
                const RowTone tone = rows_[visible_[item]].tone;
                COLORREF text = CLR_DEFAULT;
                COLORREF back = CLR_DEFAULT;
                if (ToneColors(tone, text, back)) {
                    draw->clrText = text;
                    draw->clrTextBk = back;
                    result = CDRF_NEWFONT;
                }
                if (tone == RowTone::Critical) {
                    SelectObject(draw->nmcd.hdc, ui::BoldFont());
                    result = CDRF_NEWFONT;
                }
            }
        } else {
            result = CDRF_DODEFAULT;
        }
        return true;
    }
    case LVN_COLUMNCLICK: {
        const auto* view = reinterpret_cast<const NMLISTVIEW*>(header);
        if (view->iSubItem == sortColumn_) {
            ascending_ = !ascending_;
        } else {
            sortColumn_ = view->iSubItem;
            ascending_ = true;
        }
        Rebuild();
        return true;
    }
    case LVN_ITEMCHANGED: {
        const auto* view = reinterpret_cast<const NMLISTVIEW*>(header);
        if ((view->uChanged & LVIF_STATE) != 0 && ((view->uNewState ^ view->uOldState) & (LVIS_SELECTED | LVIS_FOCUSED)) != 0 &&
            onSelectionChanged) {
            onSelectionChanged();
        }
        return true;
    }
    case LVN_ODSTATECHANGED:
        if (onSelectionChanged) {
            onSelectionChanged();
        }
        return true;
    case LVN_KEYDOWN: {
        const auto* key = reinterpret_cast<const NMLVKEYDOWN*>(header);
        if (GetKeyState(VK_CONTROL) < 0) {
            if (key->wVKey == 'C') {
                CopySelection();
            } else if (key->wVKey == 'A') {
                ListView_SetItemState(hwnd_, -1, LVIS_SELECTED, LVIS_SELECTED);
            }
        }
        return true;
    }
    case NM_RCLICK:
        ShowMenu();
        return true;
    default:
        return false;
    }
}
