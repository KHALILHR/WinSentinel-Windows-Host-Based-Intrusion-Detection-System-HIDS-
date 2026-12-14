// Pages d'inventaire ponctuel, en lecture seule : processus, fichier, clés Run et RunOnce, services, tâches
// planifiées. Mêmes collecteurs que --inventory, --file, --run-keys, --services et --tasks.

#include "Pages.h"
#include "Table.h"
#include "ViewModel.h"

#include "../WinSentinel/Console.h"
#include "../WinSentinel/FileInspector.h"
#include "../WinSentinel/LiveContext.h"
#include "../WinSentinel/ProcessCollector.h"
#include "../WinSentinel/RegistryCollector.h"
#include "../WinSentinel/StartupCollector.h"
#include "../WinSentinel/Win32Util.h"

#include "TimeFormat.h"

#include <algorithm>
#include <cstdio>
#include <optional>
#include <utility>
#include <vector>

namespace {

enum : int {
    kIdRefresh = 100,
    kIdFilter,
    kIdCount,
    kIdTable,
    kIdDetail,
    kIdModules,
    kIdPath,
    kIdBrowse,
    kIdAnalyze,
};

// Page à tableau : bouton d'actualisation, contrôles propres à la page, filtre, tableau et détail.
class ListPage : public Page {
public:
    ListPage(std::wstring title, std::vector<ColumnSpec> columns, const wchar_t* refreshText, std::wstring placeholder)
        : Page(std::move(title)), columns_(std::move(columns)), refreshText_(refreshText), placeholder_(std::move(placeholder))
    {
    }

    void Refresh() override
    {
        if (refresh_ == nullptr || loading_) {
            return;
        }
        loading_ = true;
        EnableWindow(refresh_, FALSE);
        SetStatus(L"Lecture en cours…");
        StartLoad();
    }

    void OnDpiChanged() override { table_.Rescale(); }

protected:
    virtual void CreateExtras() {}
    virtual void PlaceExtras(ui::Flow& /*flow*/, int /*available*/) {}
    virtual void StartLoad() {}
    virtual void OnExtraCommand(int /*id*/, int /*code*/) {}

    void OnCreate() override
    {
        if (refreshText_ != nullptr) {
            refresh_ = ui::Button(hwnd(), refreshText_, kIdRefresh);
        }
        CreateExtras();
        filterLabel_ = ui::Label(hwnd(), L"Filtre :");
        filter_ = ui::Edit(hwnd(), kIdFilter);
        SendMessageW(filter_, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"mots à rechercher"));
        count_ = ui::Label(hwnd(), L"", kIdCount);
        table_.Create(hwnd(), kIdTable, columns_);
        table_.onSelectionChanged = [this] { ShowDetail(); };
        detail_ = ui::TextPane(hwnd(), kIdDetail);
        ShowDetail();
    }

    void OnLayout(int width, int height) override
    {
        const int m = Margin();
        const int row = RowHeight();
        const int gap = ui::Scale(6);
        const int filterWidth = ui::FitWidth(filterLabel_) + ui::Scale(200) + ui::Scale(110) + 2 * gap;

        ui::Flow flow(m, m, row);
        if (refresh_ != nullptr) {
            flow.Add(refresh_, ui::FitWidth(refresh_), ui::Scale(14));
        }
        PlaceExtras(flow, width - m - filterWidth - ui::Scale(16) - flow.x());

        ui::Flow right(std::max(flow.x(), width - m - filterWidth), m, row);
        right.Add(filterLabel_, ui::FitWidth(filterLabel_));
        right.Add(filter_, ui::Scale(200));
        right.Add(count_, ui::Scale(110));

        const int top = m + row + gap;
        const int remaining = std::max(0, height - top - m);
        const int tableHeight = remaining * 62 / 100;
        ui::Place(table_.hwnd(), m, top, width - 2 * m, tableHeight);
        ui::Place(detail_, m, top + tableHeight + gap, width - 2 * m, remaining - tableHeight - gap);
    }

    void OnCommand(int id, int code) override
    {
        if (id == kIdRefresh && code == BN_CLICKED) {
            Refresh();
        } else if (id == kIdFilter && code == EN_CHANGE) {
            table_.SetFilter(ui::Text(filter_));
        } else {
            OnExtraCommand(id, code);
        }
    }

    bool OnNotify(const NMHDR* header, LRESULT& result) override { return table_.HandleNotify(header, result); }

    void LoadDone()
    {
        loading_ = false;
        if (refresh_ != nullptr) {
            EnableWindow(refresh_, TRUE);
        }
    }

    void ShowDetail()
    {
        const TableRow* row = table_.Selected();
        ui::SetText(detail_, row != nullptr ? row->detail : placeholder_);
        ui::SetText(count_, table_.CountText());
    }

    Table table_;

private:
    std::vector<ColumnSpec> columns_;
    const wchar_t* refreshText_;
    std::wstring placeholder_;
    HWND refresh_ = nullptr;
    HWND filterLabel_ = nullptr;
    HWND filter_ = nullptr;
    HWND count_ = nullptr;
    HWND detail_ = nullptr;
    bool loading_ = false;
};

// --- Processus ------------------------------------------------------------------------------------------

class ProcessPage : public ListPage {
public:
    ProcessPage()
        : ListPage(L"Processus",
                   {{L"PID", 64, true},
                    {L"PPID", 64, true},
                    {L"Nom", 190},
                    {L"Statut", 110},
                    {L"Signature", 150},
                    {L"Création (UTC)", 175},
                    {L"SHA-256", 220},
                    {L"Chemin", 520}},
                   L"Actualiser (F5)",
                   L"Inventaire des processus en lecture seule (Toolhelp32), avec les droits du compte courant.\n"
                   L"Pour chaque processus : chemin, heure de création, SHA-256 du fichier (CNG) et signature\n"
                   L"Authenticode (WinVerifyTrust). Un refus d'accès est consigné et l'inventaire continue.\n\n"
                   L"Couleurs : orange = signature absente ; rouge = signature invalide ; bleu = signature\n"
                   L"indéterminée ; gris = pas de fichier à juger (accès refusé, processus noyau, disparu).\n\n"
                   L"Sélectionner une ligne pour afficher son détail. Ctrl+C copie les lignes sélectionnées ;\n"
                   L"un clic sur un en-tête trie la colonne.")
    {
    }

protected:
    void CreateExtras() override { modules_ = ui::CheckBox(hwnd(), L"Modules chargés (PSAPI)", kIdModules, false); }
    void PlaceExtras(ui::Flow& flow, int) override { flow.Add(modules_, ui::FitWidth(modules_)); }
    void OnFirstShow() override { Refresh(); }

    void StartLoad() override
    {
        const bool modules = ui::Checked(modules_);
        ui::RunInBackground<ProcessInventory>(hwnd(), 0, [modules] { return CollectProcessInventory(modules, std::nullopt); });
    }

    void OnResult(std::unique_ptr<ui::Posted> posted) override
    {
        LoadDone();
        const auto* result = dynamic_cast<const ui::PostedValue<ProcessInventory>*>(posted.get());
        if (result == nullptr || !result->value) {
            SetStatus(L"Inventaire impossible : " + (result != nullptr ? result->error : std::wstring(L"résultat inattendu")));
            return;
        }
        std::vector<TableRow> rows;
        rows.reserve(result->value->processes.size());
        for (const ProcessObservation& process : result->value->processes) {
            rows.push_back(ProcessRow(process));
        }
        table_.SetRows(std::move(rows));
        SetStatus(InventorySummary(*result->value));
    }

    void OnExtraCommand(int id, int code) override
    {
        if (id == kIdModules && code == BN_CLICKED) {
            Refresh();
        }
    }

private:
    HWND modules_ = nullptr;
};

// --- Fichier --------------------------------------------------------------------------------------------

struct FileResult {
    std::wstring path;
    FileIdentity identity;
    std::uint64_t at = 0;
};

std::wstring TrimPath(std::wstring path)
{
    const auto blank = [](wchar_t c) { return c == L' ' || c == L'\t' || c == L'"'; };
    while (!path.empty() && blank(path.back())) {
        path.pop_back();
    }
    std::size_t start = 0;
    while (start < path.size() && blank(path[start])) {
        ++start;
    }
    return path.substr(start);
}

class FilePage : public ListPage {
public:
    FilePage()
        : ListPage(L"Fichier",
                   {{L"Analysé (UTC)", 175}, {L"Fichier", 420}, {L"SHA-256", 480}, {L"Signature", 320}},
                   nullptr,
                   L"Analyse d'un fichier sans l'exécuter : SHA-256 calculé par blocs avec Windows CNG, puis\n"
                   L"signature Authenticode vérifiée par WinVerifyTrust (signature intégrée, puis catalogues\n"
                   L"système), sans interface ni accès réseau.\n\n"
                   L"Saisir ou choisir un chemin, ou déposer un fichier sur la fenêtre. Chaque analyse s'ajoute\n"
                   L"au tableau ; le détail donne les commandes PowerShell de vérification indépendante.")
    {
    }

    bool AcceptsFiles() const override { return true; }
    void OpenPath(const std::wstring& path) override
    {
        ui::SetText(path_, path);
        Analyze();
    }
    void DefaultAction() override { Analyze(); }
    void Refresh() override { Analyze(); }

protected:
    void CreateExtras() override
    {
        label_ = ui::Label(hwnd(), L"Fichier :");
        path_ = ui::Edit(hwnd(), kIdPath);
        SendMessageW(path_, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"chemin complet d'un fichier"));
        browse_ = ui::Button(hwnd(), L"Parcourir…", kIdBrowse);
        analyze_ = ui::Button(hwnd(), L"Analyser", kIdAnalyze);
    }

    void PlaceExtras(ui::Flow& flow, int available) override
    {
        const int fixed = ui::FitWidth(label_) + ui::FitWidth(browse_) + ui::FitWidth(analyze_) + ui::Scale(24);
        flow.Add(label_, ui::FitWidth(label_));
        flow.Add(path_, std::max(ui::Scale(220), available - fixed));
        flow.Add(browse_, ui::FitWidth(browse_));
        flow.Add(analyze_, ui::FitWidth(analyze_));
    }

    void OnExtraCommand(int id, int code) override
    {
        if (code != BN_CLICKED) {
            return;
        }
        if (id == kIdBrowse) {
            if (const auto path = ui::AskOpenFile(hwnd(), L"Exécutables (*.exe;*.dll;*.sys)\0*.exe;*.dll;*.sys\0Tous les fichiers (*.*)\0*.*\0",
                                                  ui::Text(path_))) {
                OpenPath(*path);
            }
        } else if (id == kIdAnalyze) {
            Analyze();
        }
    }

    void OnResult(std::unique_ptr<ui::Posted> posted) override
    {
        analyzing_ = false;
        EnableWindow(analyze_, TRUE);
        const auto* result = dynamic_cast<const ui::PostedValue<FileResult>*>(posted.get());
        if (result == nullptr || !result->value) {
            SetStatus(L"Analyse impossible : " + (result != nullptr ? result->error : std::wstring(L"résultat inattendu")));
            return;
        }
        const FileResult& file = *result->value;
        table_.AddRow(FileRow(file.path, file.identity, file.at));
        table_.SelectLast();
        SetStatus(file.identity.sha256 ? L"Fichier analysé : " + std::wstring(SignatureLabel(file.identity.signature.status)) +
                                             L" ; SHA-256 " + *file.identity.sha256
                                       : L"Fichier illisible : " + HashText(file.identity));
    }

private:
    void Analyze()
    {
        const std::wstring path = TrimPath(ui::Text(path_));
        if (path.empty()) {
            ui::ShowError(hwnd(), L"Indiquer le chemin du fichier à analyser.");
            return;
        }
        if (analyzing_) {
            return;
        }
        analyzing_ = true;
        EnableWindow(analyze_, FALSE);
        SetStatus(L"Analyse en cours…");
        ui::RunInBackground<FileResult>(hwnd(), 0, [path] {
            FileResult result;
            result.path = ResolveFullPath(path);
            result.identity = InspectFile(result.path);
            result.at = PreciseNow();
            return result;
        });
    }

    HWND label_ = nullptr;
    HWND path_ = nullptr;
    HWND browse_ = nullptr;
    HWND analyze_ = nullptr;
    bool analyzing_ = false;
};

// --- Clés Run et RunOnce --------------------------------------------------------------------------------

struct RowsResult {
    std::vector<TableRow> rows;
    std::wstring summary;
};

class RunKeysPage : public ListPage {
public:
    RunKeysPage()
        : ListPage(L"Clés Run",
                   {{L"Clé", 330}, {L"État", 140}, {L"Valeur", 200}, {L"Type", 115}, {L"Données", 380}, {L"Cible (R3)", 360}},
                   L"Actualiser (F5)",
                   L"Clés Run et RunOnce lues en lecture seule (droit KEY_QUERY_VALUE seulement), avec les droits du\n"
                   L"compte courant : HKCU, HKLM vue 64 bits et HKLM vue 32 bits (WOW6432Node). Les données sont\n"
                   L"montrées telles qu'enregistrées : les variables d'environnement ne sont pas développées.\n\n"
                   L"La colonne « Cible » est le programme que Windows lancera, déduit de la donnée seule ; une cible\n"
                   L"ambiguë (en bleu) n'est jamais rapprochée d'un processus par la règle R3.")
    {
    }

protected:
    void OnFirstShow() override { Refresh(); }

    void StartLoad() override
    {
        ui::RunInBackground<RowsResult>(hwnd(), 0, [] {
            const std::vector<KeySnapshot> keys = ReadRegistryKeys(DefaultRunKeys());
            return RowsResult{RunKeyRows(keys, ReadProcessEnvironment()), RunKeysSummary(keys)};
        });
    }

    void OnResult(std::unique_ptr<ui::Posted> posted) override
    {
        LoadDone();
        auto* result = dynamic_cast<ui::PostedValue<RowsResult>*>(posted.get());
        if (result == nullptr || !result->value) {
            SetStatus(L"Lecture impossible : " + (result != nullptr ? result->error : std::wstring(L"résultat inattendu")));
            return;
        }
        table_.SetRows(std::move(result->value->rows));
        SetStatus(result->value->summary);
    }
};

// --- Services et tâches planifiées ----------------------------------------------------------------------

std::wstring InventoryFailure(const StartupInventory& inventory, StartupSource source)
{
    wchar_t code[32];
    std::swprintf(code, 32, source == StartupSource::Task ? L"code 0x%08lX" : L"erreur %lu", inventory.errorCode);
    return L"[" + inventory.failedCall + L", " + code + L"]";
}

class StartupPage : public ListPage {
public:
    explicit StartupPage(StartupSource source)
        : ListPage(source == StartupSource::Service ? L"Services" : L"Tâches planifiées",
                   source == StartupSource::Service
                       ? std::vector<ColumnSpec>{{L"Nom", 200}, {L"Nom affiché", 260}, {L"État", 95}, {L"Configuration", 300}, {L"Commande", 560}}
                       : std::vector<ColumnSpec>{{L"Tâche", 420}, {L"Nom affiché", 80}, {L"État", 95}, {L"Configuration", 110}, {L"Actions", 620}},
                   L"Actualiser (F5)",
                   source == StartupSource::Service
                       ? L"Services Windows (Win32) en lecture seule, avec les droits du compte courant : droits\n"
                         L"SC_MANAGER_ENUMERATE_SERVICE et SERVICE_QUERY_CONFIG seulement. Pour chaque service :\n"
                         L"binaire, type de démarrage, compte et état courant.\n\n"
                         L"En surveillance, un ajout, une modification ou une suppression de service est signalé."
                       : L"Tâches planifiées de tous les dossiers, tâches masquées comprises, lues en lecture seule par\n"
                         L"l'interface COM du Planificateur de tâches. Actions « exécuter un programme » : chemin et\n"
                         L"arguments, séparés par « | » ; les autres actions sont nommées par leur type.\n\n"
                         L"En surveillance, un ajout, une modification ou une suppression de tâche est signalé."),
          source_(source)
    {
    }

protected:
    void OnFirstShow() override { Refresh(); }

    void StartLoad() override
    {
        const StartupSource source = source_;
        ui::RunInBackground<RowsResult>(hwnd(), 0, [source] {
            const StartupInventory inventory = source == StartupSource::Service ? CollectServices() : CollectTasks();
            const std::wstring at = FormatFileTimeUtc(PreciseNow());
            RowsResult result;
            if (!inventory.ok) {
                result.summary = L"Inventaire impossible  " + InventoryFailure(inventory, source) + L" — " + at;
                return result;
            }
            for (const StartupItem& item : inventory.items) {
                result.rows.push_back(StartupRow(item));
            }
            result.summary = std::to_wstring(inventory.items.size()) +
                             (source == StartupSource::Service ? L" services ; illisibles : " : L" tâches ; illisibles (tâches ou dossiers) : ") +
                             std::to_wstring(inventory.unreadable) + L" — lecture du " + at;
            return result;
        });
    }

    void OnResult(std::unique_ptr<ui::Posted> posted) override
    {
        LoadDone();
        auto* result = dynamic_cast<ui::PostedValue<RowsResult>*>(posted.get());
        if (result == nullptr || !result->value) {
            SetStatus(L"Lecture impossible : " + (result != nullptr ? result->error : std::wstring(L"résultat inattendu")));
            return;
        }
        table_.SetRows(std::move(result->value->rows));
        SetStatus(result->value->summary);
    }

private:
    StartupSource source_;
};

}  // namespace

std::unique_ptr<Page> MakeProcessPage()
{
    return std::make_unique<ProcessPage>();
}

std::unique_ptr<Page> MakeFilePage()
{
    return std::make_unique<FilePage>();
}

std::unique_ptr<Page> MakeRunKeysPage()
{
    return std::make_unique<RunKeysPage>();
}

std::unique_ptr<Page> MakeServicesPage()
{
    return std::make_unique<StartupPage>(StartupSource::Service);
}

std::unique_ptr<Page> MakeTasksPage()
{
    return std::make_unique<StartupPage>(StartupSource::Task);
}
