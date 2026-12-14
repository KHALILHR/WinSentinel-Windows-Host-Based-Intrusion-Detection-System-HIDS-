#include "RunTarget.h"

#include "RegistryData.h"
#include "Text.h"
#include "WindowsPath.h"

namespace {

RunTarget Ambiguous(std::wstring reason)
{
    RunTarget target;
    target.status = TargetStatus::Ambiguous;
    target.reason = std::move(reason);
    return target;
}

std::wstring Quote(std::wstring_view text)
{
    return L"« " + EscapeForDisplay(text) + L" »";
}

}  // namespace

void Environment::Set(std::wstring name, std::wstring value)
{
    for (auto& [existingName, existingValue] : variables_) {
        if (EqualsIgnoreCase(existingName, name)) {
            existingValue = std::move(value);
            return;
        }
    }
    variables_.emplace_back(std::move(name), std::move(value));
}

const std::wstring* Environment::Find(std::wstring_view name) const
{
    for (const auto& [existingName, value] : variables_) {
        if (EqualsIgnoreCase(existingName, name)) {
            return &value;
        }
    }
    return nullptr;
}

std::optional<std::wstring> ExpandVariables(std::wstring_view text, const Environment& environment, std::wstring& unknown)
{
    std::wstring expanded;
    std::size_t i = 0;
    while (i < text.size()) {
        if (text[i] != L'%') {
            expanded += text[i++];
            continue;
        }
        const std::size_t close = text.find(L'%', i + 1);
        if (close == std::wstring_view::npos) {
            expanded.append(text.substr(i));
            break;
        }
        const std::wstring_view name = text.substr(i + 1, close - i - 1);
        if (name.empty()) {
            expanded += L'%';  // « %% » : le second « % » peut ouvrir une variable
            ++i;
            continue;
        }
        const std::wstring* value = environment.Find(name);
        if (!value) {
            unknown = std::wstring(name);
            return std::nullopt;
        }
        expanded += *value;
        i = close + 1;
    }
    return expanded;
}

std::optional<std::wstring> FindVariableReference(std::wstring_view text)
{
    std::size_t i = text.find(L'%');
    while (i != std::wstring_view::npos) {
        const std::size_t close = text.find(L'%', i + 1);
        if (close == std::wstring_view::npos) {
            return std::nullopt;
        }
        if (close > i + 1) {
            return std::wstring(text.substr(i + 1, close - i - 1));
        }
        i = close;
    }
    return std::nullopt;
}

RunTarget AnalyzeRunTarget(std::uint32_t type, std::wstring_view data, const Environment& environment)
{
    if (!IsTextType(type)) {
        return {};
    }
    if (data.find(L'\0') != std::wstring_view::npos) {
        return Ambiguous(L"caractère nul dans la donnée : la commande lue dépend du programme qui la lit");
    }

    std::wstring text(data);
    if (type == regtype::kExpandString) {
        std::wstring unknown;
        std::optional<std::wstring> expanded = ExpandVariables(text, environment, unknown);
        if (!expanded) {
            return Ambiguous(L"variable inconnue " + Quote(L"%" + unknown + L"%"));
        }
        text = std::move(*expanded);
    } else if (const std::optional<std::wstring> variable = FindVariableReference(text)) {
        return Ambiguous(L"variable " + Quote(L"%" + *variable + L"%") +
                         L" dans un REG_SZ : rien ne garantit que Windows la développe");
    }

    const std::size_t start = text.find_first_not_of(L" \t");
    if (start == std::wstring::npos) {
        return Ambiguous(L"donnée vide");
    }
    const std::wstring_view command = std::wstring_view(text).substr(start);

    std::wstring candidate;
    bool unquotedWithArguments = false;
    if (command[0] == L'"') {
        const std::size_t close = command.find(L'"', 1);
        if (close == std::wstring_view::npos) {
            return Ambiguous(L"guillemet non fermé");
        }
        candidate = std::wstring(command.substr(1, close - 1));
        if (candidate.empty()) {
            return Ambiguous(L"chemin vide entre guillemets");
        }
    } else {
        const std::size_t end = command.find_first_of(L" \t");
        candidate = std::wstring(command.substr(0, end));
        unquotedWithArguments = end != std::wstring_view::npos;
    }

    if (!IsAbsoluteWindowsPath(candidate)) {
        return Ambiguous(L"chemin relatif " + Quote(candidate) + L" : Windows chercherait le programme dans plusieurs dossiers");
    }
    const std::wstring normalized = NormalizeWindowsPath(candidate);
    if (!HasFileExtension(normalized)) {
        if (unquotedWithArguments) {
            return Ambiguous(L"sans guillemets, le premier élément " + Quote(candidate) +
                             L" n'a pas d'extension : Windows essaierait plusieurs chemins");
        }
        return Ambiguous(L"chemin sans extension " + Quote(candidate) + L" : Windows pourrait y ajouter .exe");
    }

    RunTarget target;
    target.status = TargetStatus::Determined;
    target.path = normalized;
    return target;
}
