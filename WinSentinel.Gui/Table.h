#pragma once
// Tableau de l'interface : ListView virtuelle en mode rapport. Tri par clic sur une colonne, filtre par mots,
// couleur de ligne selon sa teinte, copie de la sélection (Ctrl+C) en texte séparé par des tabulations.

#include "ViewModel.h"

#include <windows.h>
#include <commctrl.h>

#include <cstddef>
#include <functional>
#include <string>
#include <vector>

struct ColumnSpec {
    const wchar_t* title;
    int width;             // en pixels à 96 ppp
    bool numeric = false;  // tri numérique
};

class Table {
public:
    void Create(HWND parent, int id, std::vector<ColumnSpec> columns);
    HWND hwnd() const { return hwnd_; }

    void SetRows(std::vector<TableRow> rows);
    void AddRow(TableRow row);  // ajout en direct : la nouvelle ligne est rendue visible
    void Clear();
    void SetFilter(const std::wstring& filter);
    void SelectLast();

    const TableRow* Selected() const;
    std::size_t VisibleCount() const { return visible_.size(); }
    std::size_t TotalCount() const { return rows_.size(); }
    std::wstring CountText() const;  // « 12 / 89 »

    // Notifications de la ListView, transmises par la page : renvoie vrai si elle est traitée.
    bool HandleNotify(const NMHDR* header, LRESULT& result);
    void Rescale();  // largeurs des colonnes après un changement d'échelle

    std::function<void()> onSelectionChanged;

private:
    void Rebuild();
    void SortVisible();
    void UpdateSortArrows();
    void CopySelection() const;
    void ShowMenu();
    std::vector<std::size_t> SelectedRows() const;

    HWND hwnd_ = nullptr;
    std::vector<ColumnSpec> columns_;
    std::vector<TableRow> rows_;
    std::vector<std::size_t> visible_;  // indices dans rows_, dans l'ordre affiché
    std::wstring filter_;
    int sortColumn_ = -1;
    bool ascending_ = true;
};
