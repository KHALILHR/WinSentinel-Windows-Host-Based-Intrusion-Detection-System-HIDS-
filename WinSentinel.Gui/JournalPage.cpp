// Page Journal : lecture d'un journal JSON Lines de WinSentinel, verdict de la relecture stricte de --export,
// recherche d'un identifiant d'alerte et export en tableau JSON, sans jamais écraser un fichier.

#include "Pages.h"
#include "Table.h"
#include "ViewModel.h"

#include "JournalFile.h"
#include "Text.h"

#include "../WinSentinel/FileInspector.h"
#include "../WinSentinel/JournalOutputs.h"
#include "../WinSentinel/Report.h"

#include <algorithm>
#include <string>
#include <utility>
#include <vector>

namespace {

enum : int {
    kIdPath = 400,
    kIdOpen,
    kIdReload,
    kIdExport,
    kIdFilter,
    kIdCount,
    kIdVerdict,
    kIdTable,
    kIdDetail,
};

enum : int { kLoad = 1, kExport = 2 };

constexpr wchar_t kJournalFilter[] = L"Journaux JSON Lines (*.jsonl)\0*.jsonl\0Tous les fichiers (*.*)\0*.*\0";

struct LoadResult {
    std::wstring path;
    bool read = false;
    std::wstring readError;
    std::size_t bytes = 0;
    std::vector<TableRow> rows;
    JournalExport check;  // relecture stricte ; le tableau produit n'est pas conservé
};

struct ExportResult {
    bool ok = false;
    std::wstring message;
};

std::wstring ExportCounts(const JournalExport& result)
{
    return Plural(result.records, L"enregistrement", L"enregistrements") + L" : " + Plural(result.alerts, L"alerte", L"alertes") +
           L", " + Plural(result.notes, L"note", L"notes") + L", " +
           Plural(result.sessions, L"début de session", L"débuts de session") + L", " +
           Plural(result.outputEvents, L"panne ou rétablissement de sortie", L"pannes ou rétablissements de sortie");
}

class JournalPage : public Page {
public:
    JournalPage() : Page(L"Journal") {}

    bool AcceptsFiles() const override { return true; }
    void OpenPath(const std::wstring& path) override
    {
        ui::SetText(path_, path);
        Load();
    }
    void DefaultAction() override { Load(); }
    void Refresh() override { Load(); }
    void OnDpiChanged() override { table_.Rescale(); }

protected:
    void OnCreate() override
    {
        pathLabel_ = ui::Label(hwnd(), L"Journal :");
        path_ = ui::Edit(hwnd(), kIdPath);
        SendMessageW(path_, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"journal JSON Lines produit par --json"));
        open_ = ui::Button(hwnd(), L"Ouvrir…", kIdOpen);
        reload_ = ui::Button(hwnd(), L"Recharger (F5)", kIdReload);
        export_ = ui::Button(hwnd(), L"Exporter en tableau JSON…", kIdExport);
        filterLabel_ = ui::Label(hwnd(), L"Filtre :");
        filter_ = ui::Edit(hwnd(), kIdFilter);
        SendMessageW(filter_, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"identifiant, règle, mot…"));
        count_ = ui::Label(hwnd(), L"", kIdCount);
        verdict_ = ui::BoldLabel(hwnd(),
                                 L"Ouvrir un journal (ou déposer le fichier sur la fenêtre). Chaque ligne est un "
                                 L"enregistrement : début de session, alerte, note, panne de sortie ou fin de session.",
                                 kIdVerdict);
        table_.Create(hwnd(), kIdTable,
                      {{L"Ligne", 55, true},
                       {L"Type", 120},
                       {L"Heure (UTC)", 175},
                       {L"Identifiant", 235},
                       {L"Règle", 55},
                       {L"Sévérité", 80},
                       {L"Provenance", 85},
                       {L"Message", 520}});
        table_.onSelectionChanged = [this] { ShowDetail(); };
        detail_ = ui::TextPane(hwnd(), kIdDetail);
        ShowDetail();
        UpdateButtons();
    }

    void OnLayout(int width, int height) override
    {
        const int m = Margin();
        const int row = RowHeight();
        const int gap = ui::Scale(6);
        const int filterWidth = ui::FitWidth(filterLabel_) + ui::Scale(200) + ui::Scale(110) + 2 * gap;
        const int buttons = ui::FitWidth(open_) + ui::FitWidth(reload_) + ui::FitWidth(export_) + 3 * gap;

        ui::Flow flow(m, m, row);
        flow.Add(pathLabel_, ui::FitWidth(pathLabel_));
        flow.Add(path_, std::max(ui::Scale(220), width - m - flow.x() - buttons - filterWidth - ui::Scale(16)));
        flow.Add(open_, ui::FitWidth(open_));
        flow.Add(reload_, ui::FitWidth(reload_));
        flow.Add(export_, ui::FitWidth(export_), ui::Scale(16));
        flow.Add(filterLabel_, ui::FitWidth(filterLabel_));
        flow.Add(filter_, ui::Scale(200));
        flow.Add(count_, ui::Scale(110));

        int y = m + row + gap;
        ui::Place(verdict_, m, y, width - 2 * m, row);
        y += row + gap;
        const int remaining = std::max(0, height - y - m);
        const int tableHeight = remaining * 58 / 100;
        ui::Place(table_.hwnd(), m, y, width - 2 * m, tableHeight);
        ui::Place(detail_, m, y + tableHeight + gap, width - 2 * m, remaining - tableHeight - gap);
    }

    void OnCommand(int id, int code) override
    {
        if (id == kIdFilter && code == EN_CHANGE) {
            table_.SetFilter(ui::Text(filter_));
            return;
        }
        if (code != BN_CLICKED) {
            return;
        }
        switch (id) {
        case kIdOpen:
            if (const auto path = ui::AskOpenFile(hwnd(), kJournalFilter, ui::Text(path_))) {
                OpenPath(*path);
            }
            break;
        case kIdReload: Load(); break;
        case kIdExport: Export(); break;
        default: break;
        }
    }

    bool OnNotify(const NMHDR* header, LRESULT& result) override { return table_.HandleNotify(header, result); }

    COLORREF LabelColor(HWND label) const override
    {
        if (label != verdict_ || verdictState_ == 0) {
            return CLR_INVALID;
        }
        return verdictState_ > 0 ? RGB(0, 110, 45) : RGB(176, 0, 32);
    }

    void OnResult(std::unique_ptr<ui::Posted> posted) override
    {
        busy_ = false;
        UpdateButtons();
        if (posted->kind == kLoad) {
            auto* result = dynamic_cast<ui::PostedValue<LoadResult>*>(posted.get());
            if (result == nullptr || !result->value) {
                SetVerdict(-1, L"Lecture impossible : " + (result != nullptr ? result->error : std::wstring(L"résultat inattendu")));
                return;
            }
            Loaded(std::move(*result->value));
        } else if (posted->kind == kExport) {
            const auto* result = dynamic_cast<const ui::PostedValue<ExportResult>*>(posted.get());
            if (result == nullptr || !result->value) {
                ui::ShowError(hwnd(), L"Export impossible : " + (result != nullptr ? result->error : std::wstring(L"résultat inattendu")));
                return;
            }
            SetStatus(result->value->message);
            if (result->value->ok) {
                ui::ShowInfo(hwnd(), result->value->message);
            } else {
                ui::ShowError(hwnd(), result->value->message);
            }
        }
    }

private:
    void Load()
    {
        std::wstring path = ui::Text(path_);
        path.erase(std::remove(path.begin(), path.end(), L'"'), path.end());
        if (path.empty()) {
            ui::ShowError(hwnd(), L"Choisir un journal JSON Lines (Ouvrir…).");
            return;
        }
        if (busy_) {
            return;
        }
        busy_ = true;
        UpdateButtons();
        SetStatus(L"Lecture du journal…");
        ui::RunInBackground<LoadResult>(hwnd(), kLoad, [path] {
            LoadResult result;
            result.path = ResolveFullPath(path);
            std::string content;
            FileFailure failure;
            if (!ReadWholeFile(result.path, kMaxJournalBytes, content, failure)) {
                result.readError = FailureText(failure);
                return result;
            }
            result.read = true;
            result.bytes = content.size();
            result.rows = JournalRows(content);
            result.check = ExportJournal(content);
            result.check.array.clear();
            result.check.array.shrink_to_fit();
            return result;
        });
    }

    void Loaded(LoadResult result)
    {
        loaded_ = result.read ? result.path : std::wstring();
        exportable_ = false;
        if (!result.read) {
            table_.Clear();
            SetVerdict(-1, L"Journal illisible : " + EscapeForDisplay(result.path) + L"  " + result.readError);
            SetStatus(L"Journal illisible.");
            UpdateButtons();
            return;
        }
        table_.SetRows(std::move(result.rows));
        if (result.check.ok) {
            SetVerdict(1, L"Relecture stricte : journal conforme — " + ExportCounts(result.check) + L". Export possible.");
        } else {
            SetVerdict(-1, L"Relecture stricte : journal refusé — " + result.check.error +
                               L". L'export est impossible ; les lignes lisibles restent affichées.");
        }
        SetStatus(L"Journal : " + EscapeForDisplay(result.path) + L" — " + std::to_wstring(result.bytes) + L" octets, " +
                  table_.CountText() + L".");
        exportable_ = result.check.ok;
        UpdateButtons();
    }

    void Export()
    {
        if (loaded_.empty() || busy_) {
            return;
        }
        std::wstring suggestion = loaded_;
        const std::size_t dot = suggestion.find_last_of(L'.');
        const std::size_t slash = suggestion.find_last_of(L'\\');
        if (dot != std::wstring::npos && (slash == std::wstring::npos || dot > slash)) {
            suggestion.erase(dot);
        }
        suggestion += L".json";
        const auto output = ui::AskSaveFile(hwnd(), L"Tableau JSON (*.json)\0*.json\0Tous les fichiers (*.*)\0*.*\0", L"json", suggestion);
        if (!output) {
            return;
        }
        busy_ = true;
        UpdateButtons();
        const std::wstring input = loaded_;
        const std::wstring target = *output;
        ui::RunInBackground<ExportResult>(hwnd(), kExport, [input, target] {
            // Même enchaînement que --export : relecture stricte, puis création d'un fichier qui ne doit pas exister.
            ExportResult result;
            std::string content;
            FileFailure failure;
            if (!ReadWholeFile(input, kMaxJournalBytes, content, failure)) {
                result.message = L"Journal illisible : " + EscapeForDisplay(input) + L"\n" + FailureText(failure) + L"\nAucun export.";
                return result;
            }
            const JournalExport exported = ExportJournal(content);
            if (!exported.ok) {
                result.message = L"Journal refusé : " + EscapeForDisplay(input) + L"\n" + exported.error + L"\nAucun export.";
                return result;
            }
            const std::wstring path = ResolveFullPath(target);
            if (!WriteNewFile(path, exported.array, failure)) {
                const bool exists = failure.code == ERROR_FILE_EXISTS || failure.code == ERROR_ALREADY_EXISTS;
                result.message = L"Export impossible : " + EscapeForDisplay(path) + L"\n" +
                                 (exists ? L"Le fichier existe déjà : un export n'écrase jamais un fichier." : FailureText(failure));
                return result;
            }
            result.ok = true;
            result.message = L"Tableau JSON écrit : " + EscapeForDisplay(path) + L"\n" + ExportCounts(exported) + L".\n" +
                             std::to_wstring(exported.array.size()) + L" octets.";
            return result;
        });
    }

    void SetVerdict(int state, const std::wstring& text)
    {
        verdictState_ = state;
        ui::SetText(verdict_, text);
        InvalidateRect(verdict_, nullptr, TRUE);
    }

    void UpdateButtons()
    {
        EnableWindow(open_, !busy_);
        EnableWindow(reload_, !busy_);
        EnableWindow(export_, !busy_ && exportable_ && !loaded_.empty());
        ui::SetText(count_, table_.CountText());
    }

    void ShowDetail()
    {
        const TableRow* row = table_.Selected();
        ui::SetText(detail_, row != nullptr ? row->detail
                                            : L"Sélectionner une ligne pour afficher l'enregistrement JSON complet.\n\n"
                                              L"Pour retrouver une alerte, taper son identifiant (WS-…) dans le filtre ; le même\n"
                                              L"identifiant se recherche dans l'Observateur d'événements (journal Application,\n"
                                              L"source WinSentinel, recherche du texte de l'identifiant).\n\n"
                                              L"Le journal est relu sans être verrouillé : il peut être rechargé pendant une\n"
                                              L"surveillance qui y écrit.");
        ui::SetText(count_, table_.CountText());
    }

    HWND pathLabel_ = nullptr;
    HWND path_ = nullptr;
    HWND open_ = nullptr;
    HWND reload_ = nullptr;
    HWND export_ = nullptr;
    HWND filterLabel_ = nullptr;
    HWND filter_ = nullptr;
    HWND count_ = nullptr;
    HWND verdict_ = nullptr;
    HWND detail_ = nullptr;
    Table table_;
    std::wstring loaded_;
    int verdictState_ = 0;  // 1 : conforme ; -1 : refusé ou illisible
    bool busy_ = false;
    bool exportable_ = false;
};

}  // namespace

std::unique_ptr<Page> MakeJournalPage()
{
    return std::make_unique<JournalPage>();
}
