// SPDX-License-Identifier: Apache-2.0
// AegisGate Security Platform - Detection Patterns

package scanner

import (
	"regexp"
)

type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

func (s Severity) String() string {
	switch s {
	case Info:
		return "Info"
	case Low:
		return "Low"
	case Medium:
		return "Medium"
	case High:
		return "High"
	case Critical:
		return "Critical"
	default:
		return "Unknown"
	}
}

type Category string

const (
	CategoryPII            Category = "PII"
	CategoryCredential     Category = "Credential"
	CategoryFinancial      Category = "Financial"
	CategoryCryptographic  Category = "Cryptographic"
	CategoryNetwork        Category = "Network"
	CategoryPrompt         Category = "Prompt"
	CategoryXSS            Category = "XSS"
	CategoryCompliance     Category = "Compliance"
	CategoryAgentPoisoning Category = "AgentPoisoning"
)

type Pattern struct {
	Name        string
	Regex       *regexp.Regexp
	Severity    Severity
	Category    Category
	Description string
}

func ShouldBlock(severity Severity) bool {
	return severity >= High
}
