#pragma once
// Cible d'une valeur Run : le programme que Windows lancera, déduit de la donnée seule, sans rien ouvrir
// ni exécuter. Sert à la corrélation R3 ; la donnée d'origine reste conservée telle quelle dans la preuve.

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// Variables d'environnement, noms comparés sans tenir compte de la casse comme dans Windows.
class Environment {
public:
    // Ajoute la variable, ou remplace celle de même nom.
    void Set(std::wstring name, std::wstring value);
    const std::wstring* Find(std::wstring_view name) const;
    bool empty() const { return variables_.empty(); }

private:
    std::vector<std::pair<std::wstring, std::wstring>> variables_;
};

// Développe les %NOM% de `text`, comme ExpandEnvironmentStringsW. « %% » et un « % » sans « % » fermant
// restent tels quels. Renvoie nullopt dès qu'une variable est inconnue ; `unknown` reçoit alors son nom.
std::optional<std::wstring> ExpandVariables(std::wstring_view text, const Environment& environment, std::wstring& unknown);

// Premier motif %NOM% (nom non vide) de `text`, ou nullopt.
std::optional<std::wstring> FindVariableReference(std::wstring_view text);

enum class TargetStatus {
    None,        // type non textuel : Windows ne lit pas cette valeur comme une commande
    Determined,  // chemin absolu, avec extension, sans ambiguïté sur le programme lancé
    Ambiguous,   // plusieurs programmes possibles, ou chemin indéterminable sans le disque : jamais rapproché
};

struct RunTarget {
    TargetStatus status = TargetStatus::None;
    std::wstring path;    // Determined : chemin normalisé (WindowsPath.h), casse d'origine
    std::wstring reason;  // Ambiguous : explication affichée dans la preuve
};

// Analyse la donnée d'une valeur Run :
// 1. REG_EXPAND_SZ : variables développées avec `environment` (variable inconnue : ambiguë) ; REG_SZ
//    contenant un motif %NOM% : ambiguë, rien ne garantit que Windows le développe ;
// 2. entre guillemets : le programme va jusqu'au guillemet fermant (absent : ambiguë) ;
// 3. sans guillemets : le premier élément, jusqu'au premier espace ou tabulation ; c'est le premier
//    candidat que CreateProcess essaie ;
// 4. le chemin doit être absolu et porter une extension, sinon Windows chercherait dans plusieurs
//    dossiers ou essaierait plusieurs noms ;
// 5. normalisation lexicale (points finaux, « .. », séparateurs).
// Une donnée qui contient un caractère nul est ambiguë : la commande lue dépend du programme qui la lit.
RunTarget AnalyzeRunTarget(std::uint32_t type, std::wstring_view data, const Environment& environment);
