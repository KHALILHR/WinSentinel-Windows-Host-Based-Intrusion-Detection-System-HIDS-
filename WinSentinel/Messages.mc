; // Textes des événements de WinSentinel dans le journal Windows Application (étape 5).
; // Compilé par mc.exe (étape de génération de WinSentinel.vcxproj) en table de messages, incluse dans
; // les ressources de l'exécutable : l'Observateur d'événements lit ces textes dans le fichier inscrit
; // comme EventMessageFile de la source « WinSentinel ». Les identifiants sont ceux d'eventid::
; // (WinSentinel.Core/EventRecord.h), vérifiés à la compilation. %0 en fin de texte : pas de fin de ligne.

MessageIdTypedef=DWORD

LanguageNames=(Neutral=0x0000:MSG00000)

MessageId=100
SymbolicName=WS_EVENT_SESSION_START
Language=Neutral
Début de session WinSentinel %1 (%2).
%3
%4

Enregistrement JSON :
%5%0
.

MessageId=101
SymbolicName=WS_EVENT_ALERT_R1
Language=Neutral
Alerte %1 : %2, sévérité %3 (%4)
%6
Observation : %5

Enregistrement JSON :
%7%0
.

MessageId=102
SymbolicName=WS_EVENT_ALERT_R2
Language=Neutral
Alerte %1 : %2, sévérité %3 (%4)
%6
Observation : %5

Enregistrement JSON :
%7%0
.

MessageId=103
SymbolicName=WS_EVENT_ALERT_R3
Language=Neutral
Alerte %1 : %2, sévérité %3 (%4)
%6
Observation : %5

Enregistrement JSON :
%7%0
.

MessageId=110
SymbolicName=WS_EVENT_NOTE_UNDETERMINED
Language=Neutral
Note %1, sans alerte (%2)
%4
Observation : %3

Enregistrement JSON :
%5%0
.

MessageId=111
SymbolicName=WS_EVENT_NOTE_INVALID
Language=Neutral
Note %1, sans alerte (%2)
%4
Observation : %3

Enregistrement JSON :
%5%0
.

MessageId=120
SymbolicName=WS_EVENT_JSON_ERROR
Language=Neutral
Journal JSON en erreur : %2 %3
Session %1. Les enregistrements suivants seront retentés ; ils restent publiés dans ce journal.

Enregistrement JSON :
%4%0
.

MessageId=121
SymbolicName=WS_EVENT_JSON_RESTORED
Language=Neutral
Journal JSON rétabli : %2
Session %1. Enregistrements perdus pendant la panne : %3.

Enregistrement JSON :
%4%0
.

MessageId=199
SymbolicName=WS_EVENT_SESSION_END
Language=Neutral
Fin de session WinSentinel %1 : %2.
%3

Enregistrement JSON :
%4%0
.
