#include "Alert.h"

const wchar_t* RuleName(RuleId rule)
{
    switch (rule) {
    case RuleId::R1: return L"R1";
    case RuleId::R2: return L"R2";
    case RuleId::R3: return L"R3";
    }
    return L"?";
}

const wchar_t* SeverityName(Severity severity)
{
    switch (severity) {
    case Severity::Medium: return L"moyenne";
    case Severity::High: return L"haute";
    }
    return L"?";
}
