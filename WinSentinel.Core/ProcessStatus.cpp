#include "ProcessStatus.h"

namespace {

constexpr std::uint32_t kSystemPid = 4;  // réservé à System, jamais réattribué

}  // namespace

bool IsImagelessKernelProcess(std::uint32_t pid, std::uint32_t parentPid, std::uint32_t pathError)
{
    // Les deux conditions sont exigées : un processus doté d'un fichier image renvoie son chemin,
    // même s'il se présente comme enfant de System. Toute autre erreur reste un échec.
    return pathError == kErrorGenFailure && (pid == kSystemPid || parentPid == kSystemPid);
}
