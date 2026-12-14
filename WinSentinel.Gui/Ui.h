#pragma once
// Outils Win32 de l'interface : échelle et polices, création des contrôles, dialogues, presse-papiers,
// barre d'état et travaux en arrière-plan.

#include <windows.h>

#include <exception>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <utility>

namespace ui {

// Messages privés : le lParam porte un Posted à reprendre avec Receive.
constexpr UINT kMsgResult = WM_APP + 1;   // résultat d'un travail en arrière-plan
constexpr UINT kMsgSession = WM_APP + 2;  // événement d'une surveillance ou d'un rejeu

// --- Échelle et polices ---------------------------------------------------------------------------------
void SetDpi(UINT dpi);  // recrée les polices pour la nouvelle densité
UINT Dpi();
int Scale(int pixels);  // pixels à 96 ppp → pixels de l'écran courant
HFONT UiFont();
HFONT BoldFont();
HFONT MonoFont();
// Police de chaque contrôle de `root`, après un changement d'échelle.
void ApplyFonts(HWND root);

// --- Contrôles ------------------------------------------------------------------------------------------
HWND Label(HWND parent, const std::wstring& text, int id = 0);
HWND BoldLabel(HWND parent, const std::wstring& text, int id = 0);
HWND Button(HWND parent, const std::wstring& text, int id);
HWND CheckBox(HWND parent, const std::wstring& text, int id, bool checked);
HWND Edit(HWND parent, int id, const std::wstring& text = {});
HWND TextPane(HWND parent, int id);  // multiligne, lecture seule, police à chasse fixe
void Place(HWND control, int x, int y, int width, int height);
int TextWidth(HWND control, const std::wstring& text);  // largeur du texte dans la police du contrôle
int FitWidth(HWND control);                             // largeur utile d'un libellé, d'un bouton ou d'une case
std::wstring Text(HWND control);
std::wstring CrLf(const std::wstring& text);          // « \n » devient « \r\n », pour les contrôles et le presse-papiers
void SetText(HWND control, const std::wstring& text);  // texte converti par CrLf
void AppendText(HWND pane, const std::wstring& text);  // ajoute à la fin, en gardant au plus ~1 Mo de texte
bool Checked(HWND control);

// Placement en ligne, de gauche à droite.
class Flow {
public:
    Flow(int x, int y, int height) : x_(x), y_(y), height_(height) {}
    void Add(HWND control, int width, int gapAfter = -1);
    void Skip(int width) { x_ += width; }
    int x() const { return x_; }

private:
    int x_;
    int y_;
    int height_;
};

// --- Dialogues ------------------------------------------------------------------------------------------
std::optional<std::wstring> AskOpenFile(HWND owner, const wchar_t* filter, const std::wstring& initial);
// Sans demande de confirmation si le fichier existe : l'appelant décide (ajout à un journal, refus d'écraser).
std::optional<std::wstring> AskSaveFile(HWND owner, const wchar_t* filter, const wchar_t* extension, const std::wstring& initial);
void ShowError(HWND owner, const std::wstring& text);
void ShowInfo(HWND owner, const std::wstring& text);
bool Confirm(HWND owner, const std::wstring& text);
bool CopyText(HWND owner, const std::wstring& text);

// --- Barre d'état ---------------------------------------------------------------------------------------
void SetStatusBar(HWND statusBar);
void ShowStatus(const std::wstring& text);         // première partie : message de la page affichée
void ShowSessionStatus(const std::wstring& text);  // seconde partie : surveillance ou rejeu en cours

// --- Travaux en arrière-plan ----------------------------------------------------------------------------
struct Posted {
    virtual ~Posted() = default;
    int kind = 0;
};

template <typename T>
struct PostedValue : Posted {
    std::optional<T> value;
    std::wstring error;  // exception levée par le travail
};

// Remet `payload` à la fenêtre ; s'il n'y a plus de fenêtre, il est libéré.
bool Post(HWND target, UINT message, std::unique_ptr<Posted> payload);
std::unique_ptr<Posted> Receive(LPARAM lParam);

std::wstring ExceptionText(const std::exception& error);

// Exécute `work` sur un autre fil puis remet son résultat à `target` (kMsgResult, kind dans Posted).
template <typename T>
void RunInBackground(HWND target, int kind, std::function<T()> work)
{
    std::thread([target, kind, work = std::move(work)]() {
        auto result = std::make_unique<PostedValue<T>>();
        result->kind = kind;
        try {
            result->value = work();
        } catch (const std::exception& error) {
            result->error = ExceptionText(error);
        } catch (...) {
            result->error = L"erreur inattendue";
        }
        Post(target, kMsgResult, std::move(result));
    }).detach();
}

// Dossier de WinSentinelGui.exe, sans « \ » final.
std::wstring ExecutableDirectory();

}  // namespace ui
