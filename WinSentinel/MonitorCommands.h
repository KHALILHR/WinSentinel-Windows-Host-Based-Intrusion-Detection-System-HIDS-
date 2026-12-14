#pragma once
// Commandes de surveillance : lecture des clés Run (étape 3), surveillance par sondage des processus et
// des clés Run avec les règles R1, R2 et R3 (étape 4), rejeu de scénarios synthétiques, journaux JSON et
// Windows (étape 5). La surveillance et le rejeu passent par le même suivi, le même moteur, le même
// affichage et les mêmes journaux ; seule la provenance indiquée change ([réel] ou [rejeu]).

#include "CommandLine.h"
#include "StartupItems.h"

// Lecture unique. Code de sortie 1 si une clé n'a pas pu être lue (clé absente : 0).
int RunRunKeys(const Options& options);

// Étape 7 : inventaire unique des services ou des tâches planifiées, en lecture seule. Code de sortie 1
// si l'inventaire est impossible ; une entrée illisible est signalée sans changer le code.
int RunStartupInventory(StartupSource source);

// Premier cycle : référence des clés et évaluation de tous les processus ; puis un cycle par intervalle
// jusqu'à la durée ou Ctrl+C. Codes de sortie : 0 ; 3 si un journal demandé (--json, --eventlog) ne peut
// pas être ouvert, rien n'étant alors surveillé ; 4 si un enregistrement a été perdu par un journal.
int RunMonitor(const Options& options);

// Code de sortie 1 si le fichier est illisible ou invalide : rien n'est alors rejoué. Codes 3 et 4 comme
// pour la surveillance. Les alertes ne changent pas le code de sortie.
int RunReplay(const Options& options);

// Relit strictement un journal JSON Lines et l'écrit en tableau JSON dans un nouveau fichier. Codes de
// sortie : 0 ; 1 si le journal est illisible ou invalide ; 3 si le fichier d'export existe déjà ou ne
// peut pas être créé.
int RunExport(const Options& options);
