// SPDX-License-Identifier: Apache-2.0
// ========================================================================
// AegisGate Security Platform - Plugin System for Custom Detectors
// ========================================================================
//
// YAML-defined custom detection rules.
//
// A YAMLPlugin loads from a .yaml pattern file (or .aegisgate-plugins/ in
// the scan root), compiles its rules into regex patterns, and implements
// DetectorPlugin (Name/Init/Detect/Rules). Detected content yields standard
// GitFinding results; RegisterPluginsWithDetector promotes plugin rules into
// the detector engine's PatternDef set so they run with the core patterns.
//
// =========================================================================

package plugins
