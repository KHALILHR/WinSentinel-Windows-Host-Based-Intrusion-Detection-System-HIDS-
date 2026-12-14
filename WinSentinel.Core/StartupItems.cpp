#include "StartupItems.h"

#include "Text.h"

#include <map>

namespace {

std::map<std::wstring, const StartupItem*> ByName(const std::vector<StartupItem>& items)
{
    std::map<std::wstring, const StartupItem*> map;
    for (const StartupItem& item : items) {
        map.emplace(FoldCaseForComparison(item.name), &item);
    }
    return map;
}

std::wstring Shown(const std::wstring& text)
{
    return text.empty() ? std::wstring(L"(vide)") : EscapeForDisplay(text);
}

}  // namespace

std::vector<StartupChange> CompareStartupItems(const std::vector<StartupItem>& before, const std::vector<StartupItem>& after)
{
    const auto old = ByName(before);
    const auto now = ByName(after);
    std::vector<StartupChange> changes;
    auto o = old.begin();
    auto n = now.begin();
    while (o != old.end() || n != now.end()) {
        if (n == now.end() || (o != old.end() && o->first < n->first)) {
            changes.push_back({StartupChangeKind::Removed, *o->second, std::nullopt});
            ++o;
        } else if (o == old.end() || n->first < o->first) {
            changes.push_back({StartupChangeKind::Added, std::nullopt, *n->second});
            ++n;
        } else {
            if (o->second->command != n->second->command || o->second->detail != n->second->detail) {
                changes.push_back({StartupChangeKind::Modified, *o->second, *n->second});
            }
            ++o;
            ++n;
        }
    }
    return changes;
}

std::wstring StartupSourceName(StartupSource source)
{
    return source == StartupSource::Service ? L"service" : L"tâche planifiée";
}

std::wstring StartupChangeLabel(const StartupChange& change)
{
    const StartupItem& item = change.after ? *change.after : *change.before;
    const wchar_t* kind = change.kind == StartupChangeKind::Added ? L"AJOUT" : change.kind == StartupChangeKind::Modified ? L"MODIF." : L"SUPPRESSION";
    std::wstring label = std::wstring(kind) + (item.source == StartupSource::Service ? L" SERVICE" : L" TÂCHE");
    if (label.size() < 18) {
        label.append(18 - label.size(), L' ');
    }
    return label;
}

std::wstring FormatStartupChangeDetail(const StartupChange& change)
{
    std::wstring text;
    if (change.kind == StartupChangeKind::Modified) {
        if (change.before->command != change.after->command) {
            text += L"        Avant     : " + Shown(change.before->command) + L"\n";
            text += L"        Après     : " + Shown(change.after->command) + L"\n";
        }
        if (change.before->detail != change.after->detail) {
            text += L"        Détail    : " + Shown(change.before->detail) + L" -> " + Shown(change.after->detail) + L"\n";
        }
        return text;
    }
    const StartupItem& item = change.after ? *change.after : *change.before;
    text += L"        Commande  : " + Shown(item.command) + L"\n";
    text += L"        Détail    : " + Shown(item.detail) + L"\n";
    return text;
}
