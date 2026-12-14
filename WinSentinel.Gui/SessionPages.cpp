// Pages Surveillance et Rejeu : paramètres de --monitor et --replay, journaux demandés, alertes en direct
// avec leurs preuves, et texte de la console de l'agent. La session tourne sur un fil de travail (Session.h).

#include "Pages.h"
#include "Session.h"
#include "Table.h"
#include "ViewModel.h"

#include "CommandLine.h"
#include "RegistryData.h"

#include "../WinSentinel/Win32Util.h"

#include <algorithm>
#include <cwchar>
#include <functional>
#include <optional>
#include <thread>
#include <utility>
#include <variant>

namespace {

enum : int {
    kIdStart = 300,
    kIdStop,
    kIdJsonCheck,
    kIdJsonPath,
    kIdJsonBrowse,
    kIdEventLog,
    kIdViewJournal,
    kIdAlerts,
    kIdDetail,
    kIdConsole,
    kIdCounters,
    kIdInterval,
    kIdDuration,
    kIdWindow,
    kIdKey,
    kIdReplayPath,
    kIdReplayBrowse,
};

constexpr UINT_PTR kTimerElapsed = 1;

constexpr wchar_t kJournalFilter[] = L"Journaux JSON Lines (*.jsonl)\0*.jsonl\0Tous les fichiers (*.*)\0*.*\0";

struct SessionEvent : ui::Posted {
    enum class Type { Text, Finding, Progress, Finished };
    Type type = Type::Text;
    std::wstring text;  // Text : texte de la console ; Finding : détail du constat
    std::optional<Finding> finding;
    SessionProgress progress;
    int exitCode = 0;
};

// Remet les événements de la session à la page, depuis le fil de travail.
class PostingObserver : public SessionObserver {
public:
    explicit PostingObserver(HWND target) : target_(target) {}

    void OnText(std::wstring text) override
    {
        auto event = std::make_unique<SessionEvent>();
        event->text = std::move(text);
        ui::Post(target_, ui::kMsgSession, std::move(event));
    }

    void OnFinding(const Finding& finding, std::wstring detail) override
    {
        auto event = std::make_unique<SessionEvent>();
        event->type = SessionEvent::Type::Finding;
        event->finding = finding;
        event->text = std::move(detail);
        ui::Post(target_, ui::kMsgSession, std::move(event));
    }

    void OnProgress(const SessionProgress& progress) override
    {
        auto event = std::make_unique<SessionEvent>();
        event->type = SessionEvent::Type::Progress;
        event->progress = progress;
        ui::Post(target_, ui::kMsgSession, std::move(event));
    }

private:
    HWND target_;
};

// Nombre entier de secondes entre `low` et `high` ; vide accepté si `optional`. Message d'erreur sinon.
bool ReadSeconds(HWND edit, const wchar_t* name, std::uint32_t low, std::uint32_t high, bool optional,
                 std::optional<std::uint32_t>& value, std::wstring& error)
{
    std::wstring text = ui::Text(edit);
    text.erase(std::remove(text.begin(), text.end(), L' '), text.end());
    value.reset();
    if (text.empty()) {
        if (optional) {
            return true;
        }
        error = std::wstring(name) + L" : valeur obligatoire.";
        return false;
    }
    if (text.size() > 9 || !std::all_of(text.begin(), text.end(), [](wchar_t c) { return c >= L'0' && c <= L'9'; })) {
        error = std::wstring(name) + L" : nombre entier de secondes attendu.";
        return false;
    }
    const unsigned long number = std::wcstoul(text.c_str(), nullptr, 10);
    if (number < low || number > high) {
        error = std::wstring(name) + L" : de " + std::to_wstring(low) + L" à " + std::to_wstring(high) + L" s.";
        return false;
    }
    value = static_cast<std::uint32_t>(number);
    return true;
}

std::wstring Elapsed(ULONGLONG milliseconds)
{
    const ULONGLONG seconds = milliseconds / 1000;
    wchar_t text[32];
    std::swprintf(text, 32, L"%02llu:%02llu:%02llu", seconds / 3600, (seconds / 60) % 60, seconds % 60);
    return text;
}

// Partie commune : journaux demandés, compteurs, alertes, détail et console.
class SessionPage : public Page {
public:
    explicit SessionPage(std::wstring title) : Page(std::move(title)) {}

    ~SessionPage() override
    {
        if (worker_.joinable()) {
            if (stop_.valid()) {
                SetEvent(stop_.get());
            }
            worker_.join();
        }
    }

    bool Busy() const override { return running_; }
    void OnDpiChanged() override { alerts_.Rescale(); }

protected:
    virtual void CreateOptions() = 0;
    virtual void PlaceOptions(int y, int width) = 0;
    virtual void CreateActions() = 0;
    virtual void PlaceActions(ui::Flow& flow) = 0;
    virtual int ActionsWidth() const = 0;
    virtual std::wstring DefaultJournalName() const = 0;
    virtual void UpdateActions() = 0;
    virtual std::wstring CountersText() const = 0;
    virtual void SessionEnded(int /*code*/) {}

    void OnCreate() override
    {
        CreateOptions();
        jsonCheck_ = ui::CheckBox(hwnd(), L"Journal JSON :", kIdJsonCheck, false);
        jsonPath_ = ui::Edit(hwnd(), kIdJsonPath, ui::ExecutableDirectory() + L"\\" + DefaultJournalName());
        jsonBrowse_ = ui::Button(hwnd(), L"Parcourir…", kIdJsonBrowse);
        eventLog_ = ui::CheckBox(hwnd(), L"Journal Windows (Application)", kIdEventLog, false);
        CreateActions();
        viewJournal_ = ui::Button(hwnd(), L"Voir le journal", kIdViewJournal);
        counters_ = ui::BoldLabel(hwnd(), L"", kIdCounters);
        alerts_.Create(hwnd(), kIdAlerts,
                       {{L"Heure (UTC)", 165}, {L"Identifiant", 215}, {L"Règle", 48}, {L"Sévérité", 70}, {L"Provenance", 76}, {L"Message", 420}});
        alerts_.onSelectionChanged = [this] { ShowDetail(); };
        detail_ = ui::TextPane(hwnd(), kIdDetail);
        console_ = ui::TextPane(hwnd(), kIdConsole);
        ShowDetail();
        UpdateControls();
    }

    void OnLayout(int width, int height) override
    {
        const int m = Margin();
        const int row = RowHeight();
        const int gap = ui::Scale(6);
        int y = m;
        PlaceOptions(y, width);
        y += row + gap;

        ui::Flow flow(m, y, row);
        flow.Add(jsonCheck_, ui::FitWidth(jsonCheck_));
        const int rightPart = ui::FitWidth(jsonBrowse_) + ui::FitWidth(eventLog_) + ActionsWidth() + ui::FitWidth(viewJournal_) +
                              ui::Scale(16) * 2 + gap * 3;
        flow.Add(jsonPath_, std::max(ui::Scale(180), width - m - flow.x() - rightPart));
        flow.Add(jsonBrowse_, ui::FitWidth(jsonBrowse_), ui::Scale(16));
        flow.Add(eventLog_, ui::FitWidth(eventLog_), ui::Scale(16));
        PlaceActions(flow);
        flow.Add(viewJournal_, ui::FitWidth(viewJournal_));
        y += row + gap;

        ui::Place(counters_, m, y, width - 2 * m, row);
        y += row + gap;

        const int remaining = std::max(0, height - y - m);
        const int top = remaining * 56 / 100;
        const int listWidth = (width - 2 * m - gap) * 56 / 100;
        ui::Place(alerts_.hwnd(), m, y, listWidth, top);
        ui::Place(detail_, m + listWidth + gap, y, width - 2 * m - listWidth - gap, top);
        ui::Place(console_, m, y + top + gap, width - 2 * m, remaining - top - gap);
    }

    void OnCommand(int id, int code) override
    {
        if (code == BN_CLICKED && id == kIdJsonCheck) {
            UpdateControls();
        } else if (code == BN_CLICKED && id == kIdJsonBrowse) {
            if (const auto path = ui::AskSaveFile(hwnd(), kJournalFilter, L"jsonl", ui::Text(jsonPath_))) {
                ui::SetText(jsonPath_, *path);
                SendMessageW(jsonCheck_, BM_SETCHECK, BST_CHECKED, 0);
                UpdateControls();
            }
        } else if (code == BN_CLICKED && id == kIdViewJournal && !lastJournal_.empty()) {
            app::OpenInPage(PageId::Journal, lastJournal_);
        }
    }

    bool OnNotify(const NMHDR* header, LRESULT& result) override { return alerts_.HandleNotify(header, result); }

    void OnTimer(UINT_PTR id) override
    {
        if (id == kTimerElapsed) {
            UpdateCounters();
        }
    }

    COLORREF LabelColor(HWND label) const override
    {
        if (label != counters_) {
            return CLR_INVALID;
        }
        if (running_) {
            return RGB(0, 84, 166);
        }
        if (finished_ && exitCode_ != 0) {
            return RGB(176, 0, 32);
        }
        return progress_.totals.r3 > 0 ? RGB(128, 0, 18) : CLR_INVALID;
    }

    // Journal JSON demandé : chemin, vide si la case n'est pas cochée ; faux si le chemin manque.
    bool JournalChoice(std::wstring& jsonPath, bool& eventLog)
    {
        jsonPath.clear();
        if (ui::Checked(jsonCheck_)) {
            jsonPath = ui::Text(jsonPath_);
            if (jsonPath.empty()) {
                ui::ShowError(hwnd(), L"Indiquer le fichier du journal JSON, ou décocher « Journal JSON ».");
                return false;
            }
        }
        eventLog = ui::Checked(eventLog_);
        return true;
    }

    void StartWorker(std::function<int(SessionObserver&)> run, const std::wstring& jsonPath)
    {
        if (worker_.joinable()) {
            worker_.join();
        }
        alerts_.Clear();
        ui::SetText(console_, L"");
        progress_ = {};
        alertCount_ = 0;
        noteCount_ = 0;
        finished_ = false;
        exitCode_ = 0;
        lastJournal_ = jsonPath;
        running_ = true;
        startedAt_ = GetTickCount64();
        endedAt_ = 0;
        UpdateControls();
        UpdateCounters();
        SetTimer(hwnd(), kTimerElapsed, 1000, nullptr);

        HWND target = hwnd();
        worker_ = std::thread([target, run = std::move(run)]() {
            PostingObserver observer(target);
            int code = 1;
            try {
                code = run(observer);
            } catch (const std::exception& error) {
                observer.OnText(L"\nSession interrompue par une erreur : " + ui::ExceptionText(error) + L"\n");
            } catch (...) {
                observer.OnText(L"\nSession interrompue par une erreur inattendue.\n");
            }
            auto done = std::make_unique<SessionEvent>();
            done->type = SessionEvent::Type::Finished;
            done->exitCode = code;
            ui::Post(target, ui::kMsgSession, std::move(done));
        });
    }

    void OnSession(std::unique_ptr<ui::Posted> posted) override
    {
        auto* event = dynamic_cast<SessionEvent*>(posted.get());
        if (event == nullptr) {
            return;
        }
        switch (event->type) {
        case SessionEvent::Type::Text:
            ui::AppendText(console_, event->text);
            break;
        case SessionEvent::Type::Finding:
            if (event->finding) {
                ++(std::holds_alternative<Alert>(*event->finding) ? alertCount_ : noteCount_);
                alerts_.AddRow(FindingRow(*event->finding, std::move(event->text)));
                if (alerts_.Selected() == nullptr) {
                    ShowDetail();
                }
                UpdateCounters();
            }
            break;
        case SessionEvent::Type::Progress:
            progress_ = event->progress;
            UpdateCounters();
            break;
        case SessionEvent::Type::Finished:
            if (worker_.joinable()) {
                worker_.join();
            }
            KillTimer(hwnd(), kTimerElapsed);
            running_ = false;
            finished_ = true;
            exitCode_ = event->exitCode;
            endedAt_ = GetTickCount64();
            UpdateControls();
            UpdateCounters();
            SessionEnded(exitCode_);
            app::SessionFinished();
            break;
        }
    }

    void UpdateControls()
    {
        const bool idle = !running_;
        EnableWindow(jsonCheck_, idle);
        EnableWindow(jsonPath_, idle && ui::Checked(jsonCheck_));
        EnableWindow(jsonBrowse_, idle);
        EnableWindow(eventLog_, idle);
        EnableWindow(viewJournal_, idle && finished_ && !lastJournal_.empty() && exitCode_ != 3);
        UpdateActions();
    }

    void UpdateCounters()
    {
        ui::SetText(counters_, CountersText());
        InvalidateRect(counters_, nullptr, TRUE);
    }

    std::wstring RuleCounts() const
    {
        const ReportTotals& t = progress_.totals;
        return L"R1 " + std::to_wstring(t.r1) + L" · R2 " + std::to_wstring(t.r2) + L" · R3 " + std::to_wstring(t.r3) +
               L" · notes " + std::to_wstring(t.notes);
    }

    std::wstring ChangeCounts() const
    {
        const ReportTotals& t = progress_.totals;
        return Plural(t.added, L"ajout", L"ajouts") + L", " + Plural(t.modified, L"modification", L"modifications") + L", " +
               Plural(t.removed, L"suppression", L"suppressions") + L", " +
               Plural(t.errors, L"erreur de lecture", L"erreurs de lecture");
    }

    // Rien si la session s'est bien terminée, sinon la cause entre parenthèses.
    std::wstring Outcome() const
    {
        return exitCode_ == 0 ? std::wstring() : L" (" + ExitCodeText(exitCode_) + L")";
    }

    std::wstring Duration() const
    {
        return Elapsed((running_ ? GetTickCount64() : endedAt_) - startedAt_);
    }

    void ShowDetail()
    {
        const TableRow* row = alerts_.Selected();
        ui::SetText(detail_, row != nullptr ? row->detail
                                            : L"Sélectionner une alerte ou une note pour afficher ses preuves.\n\n"
                                              L"Couleurs : rouge = sévérité haute (R3) ; orange = sévérité\n"
                                              L"moyenne (R1, R2) ; bleu = note (signature indéterminée ou\n"
                                              L"invalide, jamais une alerte).\n\n"
                                              L"Chaque identifiant se retrouve dans le journal JSON et dans\n"
                                              L"l'Observateur d'événements (journal Application, source\n"
                                              L"WinSentinel), si ces journaux sont demandés.");
    }

    bool running_ = false;
    bool finished_ = false;
    int exitCode_ = 0;
    SessionProgress progress_;
    std::size_t alertCount_ = 0;
    std::size_t noteCount_ = 0;
    ULONGLONG startedAt_ = 0;
    ULONGLONG endedAt_ = 0;
    std::wstring lastJournal_;
    UniqueHandle stop_;

private:
    HWND jsonCheck_ = nullptr;
    HWND jsonPath_ = nullptr;
    HWND jsonBrowse_ = nullptr;
    HWND eventLog_ = nullptr;
    HWND viewJournal_ = nullptr;
    HWND counters_ = nullptr;
    HWND detail_ = nullptr;
    HWND console_ = nullptr;
    Table alerts_;
    std::thread worker_;
};

// --- Surveillance ---------------------------------------------------------------------------------------

class MonitorPage : public SessionPage {
public:
    MonitorPage() : SessionPage(L"Surveillance") {}

    void DefaultAction() override { Start(); }
    void RequestStop() override { Stop(); }

protected:
    void CreateOptions() override
    {
        intervalLabel_ = ui::Label(hwnd(), L"Intervalle (s) :");
        interval_ = ui::Edit(hwnd(), kIdInterval, std::to_wstring(kDefaultIntervalSeconds));
        durationLabel_ = ui::Label(hwnd(), L"Durée (s) :");
        duration_ = ui::Edit(hwnd(), kIdDuration);
        SendMessageW(duration_, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"jusqu'à l'arrêt"));
        windowLabel_ = ui::Label(hwnd(), L"Fenêtre R3 (s) :");
        window_ = ui::Edit(hwnd(), kIdWindow, std::to_wstring(kDefaultWindowSeconds));
        keyLabel_ = ui::Label(hwnd(), L"Clé d'essai :");
        key_ = ui::Edit(hwnd(), kIdKey);
        SendMessageW(key_, EM_SETCUEBANNER, TRUE,
                     reinterpret_cast<LPARAM>(L"facultative, ex. HKCU\\Software\\WinSentinel.Essai (remplace les clés Run)"));
    }

    void PlaceOptions(int y, int width) override
    {
        ui::Flow flow(Margin(), y, RowHeight());
        flow.Add(intervalLabel_, ui::FitWidth(intervalLabel_));
        flow.Add(interval_, ui::Scale(60), ui::Scale(18));
        flow.Add(durationLabel_, ui::FitWidth(durationLabel_));
        flow.Add(duration_, ui::Scale(110), ui::Scale(18));
        flow.Add(windowLabel_, ui::FitWidth(windowLabel_));
        flow.Add(window_, ui::Scale(60), ui::Scale(18));
        flow.Add(keyLabel_, ui::FitWidth(keyLabel_));
        flow.Add(key_, std::max(ui::Scale(200), width - Margin() - flow.x()));
    }

    void CreateActions() override
    {
        start_ = ui::Button(hwnd(), L"Démarrer", kIdStart);
        stopButton_ = ui::Button(hwnd(), L"Arrêter", kIdStop);
    }

    void PlaceActions(ui::Flow& flow) override
    {
        flow.Add(start_, ui::FitWidth(start_));
        flow.Add(stopButton_, ui::FitWidth(stopButton_), ui::Scale(16));
    }

    int ActionsWidth() const override { return ui::FitWidth(start_) + ui::FitWidth(stopButton_) + ui::Scale(22); }
    std::wstring DefaultJournalName() const override { return L"alertes.jsonl"; }

    void UpdateActions() override
    {
        for (HWND edit : {interval_, duration_, window_, key_}) {
            EnableWindow(edit, !running_);
        }
        EnableWindow(start_, !running_);
        EnableWindow(stopButton_, running_ && !stopping_);
    }

    void OnCommand(int id, int code) override
    {
        if (code == BN_CLICKED && id == kIdStart) {
            Start();
        } else if (code == BN_CLICKED && id == kIdStop) {
            Stop();
        } else {
            SessionPage::OnCommand(id, code);
        }
    }

    std::wstring CountersText() const override
    {
        if (!running_ && !finished_) {
            return L"Prête. La surveillance lit les processus, les clés Run et RunOnce, les services et les tâches planifiées "
                   L"à chaque intervalle et applique R1, R2 et R3.";
        }
        std::wstring state = running_ ? (stopping_ ? L"Arrêt demandé, fin du cycle en cours" : L"Surveillance en cours")
                                      : L"Surveillance terminée" + Outcome();
        std::wstring text = state + L" — " + Duration() + L" — " +
                            Plural(progress_.totals.reads, L"lecture", L"lectures") + L" — " + RuleCounts() + L" — Run : " +
                            ChangeCounts();
        if (watchStartup_) {
            text += L" — services et tâches : " + Plural(progress_.startupChanges, L"changement", L"changements");
        }
        return text;
    }

    void SessionEnded(int code) override
    {
        stopping_ = false;
        UpdateActions();
        ui::ShowSessionStatus(L"Surveillance terminée : " + Plural(alertCount_, L"alerte", L"alertes") + L", " +
                              Plural(noteCount_, L"note", L"notes"));
        SetStatus(L"Surveillance terminée : " + ExitCodeText(code) + L".");
        if (code == 3 && active() && !app::Closing()) {
            ui::ShowError(hwnd(), L"La surveillance n'a pas démarré : un journal demandé ne peut pas être ouvert.\n"
                                  L"Le diagnostic figure dans la zone de texte du bas.");
        } else if (code == 4 && active() && !app::Closing()) {
            ui::ShowError(hwnd(), L"Au moins un enregistrement a été perdu par un journal pendant la session.\n"
                                  L"Le bilan des journaux figure dans la zone de texte du bas.");
        }
    }

    void OnSession(std::unique_ptr<ui::Posted> posted) override
    {
        SessionPage::OnSession(std::move(posted));
        if (running_) {
            ui::ShowSessionStatus(L"Surveillance en cours : " + Plural(progress_.totals.reads, L"lecture", L"lectures") + L", " +
                                  Plural(alertCount_, L"alerte", L"alertes"));
        }
    }

private:
    void Start()
    {
        if (running_) {
            return;
        }
        std::wstring error;
        std::optional<std::uint32_t> interval, duration, window;
        if (!ReadSeconds(interval_, L"Intervalle", 1, kMaxIntervalSeconds, false, interval, error) ||
            !ReadSeconds(duration_, L"Durée", 1, kMaxDurationSeconds, true, duration, error) ||
            !ReadSeconds(window_, L"Fenêtre R3", 1, kMaxWindowSeconds, false, window, error)) {
            ui::ShowError(hwnd(), error);
            return;
        }
        MonitorSettings settings;
        settings.intervalSeconds = *interval;
        settings.durationSeconds = duration;
        settings.windowSeconds = *window;
        const std::wstring keyText = ui::Text(key_);
        if (!keyText.empty()) {
            settings.key = ParseKeyPath(keyText);
            if (!settings.key) {
                ui::ShowError(hwnd(), L"Clé d'essai invalide : HKCU\\… ou HKLM\\… attendu (sous-clé non vide).");
                return;
            }
        }
        if (!JournalChoice(settings.jsonPath, settings.eventLog)) {
            return;
        }
        if (!stop_.valid()) {
            stop_ = UniqueHandle(CreateEventW(nullptr, TRUE, FALSE, nullptr));
            if (!stop_.valid()) {
                ui::ShowError(hwnd(), L"Surveillance impossible  [CreateEventW, erreur " + std::to_wstring(GetLastError()) + L"]");
                return;
            }
        }
        ResetEvent(stop_.get());
        stopping_ = false;
        watchStartup_ = !settings.key.has_value();
        HANDLE stop = stop_.get();
        StartWorker([settings, stop](SessionObserver& observer) { return RunMonitorSession(settings, stop, observer); },
                    settings.jsonPath);
        SetStatus(L"Surveillance démarrée.");
    }

    void Stop()
    {
        if (!running_ || stopping_ || !stop_.valid()) {
            return;
        }
        stopping_ = true;
        SetEvent(stop_.get());
        UpdateActions();
        UpdateCounters();
        SetStatus(L"Arrêt demandé : fin du cycle en cours, puis bilan et fin de session dans les journaux.");
    }

    HWND intervalLabel_ = nullptr;
    HWND interval_ = nullptr;
    HWND durationLabel_ = nullptr;
    HWND duration_ = nullptr;
    HWND windowLabel_ = nullptr;
    HWND window_ = nullptr;
    HWND keyLabel_ = nullptr;
    HWND key_ = nullptr;
    HWND start_ = nullptr;
    HWND stopButton_ = nullptr;
    bool stopping_ = false;
    bool watchStartup_ = true;
};

// --- Rejeu ----------------------------------------------------------------------------------------------

class ReplayPage : public SessionPage {
public:
    ReplayPage() : SessionPage(L"Rejeu") {}

    bool AcceptsFiles() const override { return true; }
    void OpenPath(const std::wstring& path) override
    {
        ui::SetText(path_, path);
        Run();
    }
    void DefaultAction() override { Run(); }
    void Refresh() override { Run(); }

protected:
    void CreateOptions() override
    {
        pathLabel_ = ui::Label(hwnd(), L"Scénario :");
        // Données de démonstration à côté de l'exécutable, comme dans la VM (DATA\det-01-scenario.jsonl).
        const std::wstring sample = ui::ExecutableDirectory() + L"\\DATA\\det-01-scenario.jsonl";
        const DWORD attributes = GetFileAttributesW(sample.c_str());
        const bool exists = attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0;
        path_ = ui::Edit(hwnd(), kIdReplayPath, exists ? sample : std::wstring());
        SendMessageW(path_, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"fichier JSON Lines de données synthétiques"));
        browse_ = ui::Button(hwnd(), L"Parcourir…", kIdReplayBrowse);
        windowLabel_ = ui::Label(hwnd(), L"Fenêtre R3 (s) :");
        window_ = ui::Edit(hwnd(), kIdWindow, std::to_wstring(kDefaultWindowSeconds));
    }

    void PlaceOptions(int y, int width) override
    {
        ui::Flow flow(Margin(), y, RowHeight());
        flow.Add(pathLabel_, ui::FitWidth(pathLabel_));
        const int rest = ui::FitWidth(browse_) + ui::FitWidth(windowLabel_) + ui::Scale(60) + ui::Scale(18) + ui::Scale(12) + Margin();
        flow.Add(path_, std::max(ui::Scale(240), width - flow.x() - rest));
        flow.Add(browse_, ui::FitWidth(browse_), ui::Scale(18));
        flow.Add(windowLabel_, ui::FitWidth(windowLabel_));
        flow.Add(window_, ui::Scale(60));
    }

    void CreateActions() override { run_ = ui::Button(hwnd(), L"Rejouer", kIdStart); }
    void PlaceActions(ui::Flow& flow) override { flow.Add(run_, ui::FitWidth(run_), ui::Scale(16)); }
    int ActionsWidth() const override { return ui::FitWidth(run_) + ui::Scale(16); }
    std::wstring DefaultJournalName() const override { return L"rejeu.jsonl"; }

    void UpdateActions() override
    {
        EnableWindow(run_, !running_);
        EnableWindow(path_, !running_);
        EnableWindow(browse_, !running_);
        EnableWindow(window_, !running_);
    }

    void OnCommand(int id, int code) override
    {
        if (code == BN_CLICKED && id == kIdStart) {
            Run();
        } else if (code == BN_CLICKED && id == kIdReplayBrowse) {
            if (const auto path = ui::AskOpenFile(hwnd(), kJournalFilter, ui::Text(path_))) {
                OpenPath(*path);
            }
        } else {
            SessionPage::OnCommand(id, code);
        }
    }

    std::wstring CountersText() const override
    {
        if (!running_ && !finished_) {
            return L"Prêt. Le rejeu applique le même suivi et les mêmes règles qu'en surveillance à des états synthétiques : "
                   L"provenance [rejeu].";
        }
        if (running_) {
            return L"Rejeu en cours…";
        }
        return L"Rejeu terminé" + Outcome() + L" — " + Plural(progress_.totals.reads, L"état", L"états") + L" — " +
               RuleCounts() + L" — " + ChangeCounts() + L" — " +
               Plural(progress_.instancesExamined, L"instance examinée", L"instances examinées");
    }

    void SessionEnded(int code) override
    {
        SetStatus(L"Rejeu : " + ExitCodeText(code) + L" ; " + Plural(alertCount_, L"alerte", L"alertes") + L", " +
                  Plural(noteCount_, L"note", L"notes") + L".");
        if (code != 0 && active() && !app::Closing()) {
            ui::ShowError(hwnd(), L"Rejeu : " + ExitCodeText(code) + L".\nLe diagnostic figure dans la zone de texte du bas.");
        }
    }

private:
    void Run()
    {
        if (running_) {
            return;
        }
        std::wstring path = ui::Text(path_);
        path.erase(std::remove(path.begin(), path.end(), L'"'), path.end());
        if (path.empty()) {
            ui::ShowError(hwnd(), L"Choisir le fichier de rejeu (JSON Lines), par exemple DATA\\det-01-scenario.jsonl.");
            return;
        }
        std::wstring error;
        std::optional<std::uint32_t> window;
        if (!ReadSeconds(window_, L"Fenêtre R3", 1, kMaxWindowSeconds, false, window, error)) {
            ui::ShowError(hwnd(), error);
            return;
        }
        ReplaySettings settings;
        settings.replayPath = path;
        settings.windowSeconds = *window;
        if (!JournalChoice(settings.jsonPath, settings.eventLog)) {
            return;
        }
        StartWorker([settings](SessionObserver& observer) { return RunReplaySession(settings, observer); }, settings.jsonPath);
        SetStatus(L"Rejeu en cours…");
    }

    HWND pathLabel_ = nullptr;
    HWND path_ = nullptr;
    HWND browse_ = nullptr;
    HWND windowLabel_ = nullptr;
    HWND window_ = nullptr;
    HWND run_ = nullptr;
};

}  // namespace

std::unique_ptr<Page> MakeMonitorPage()
{
    return std::make_unique<MonitorPage>();
}

std::unique_ptr<Page> MakeReplayPage()
{
    return std::make_unique<ReplayPage>();
}
