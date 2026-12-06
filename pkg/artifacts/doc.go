// SPDX-License-Identifier: Apache-2.0
// ========================================================================
// AegisGate Security Platform - Artifact Discovery: File Walker, Gitignore, Archive Extraction
// ========================================================================
//
// Discovers and prepares scannable AI artifacts.
//
// The walker traverses a directory tree, classifying files by extension and
// path context into artifact classes (prompts, code, config, docs), skipping
// binary content, symlinks loops, oversized files, and ignored paths. The
// .gitignore parser compiles gitignore glob patterns into matchers, with
// hierarchy support (nested .gitignore files, last-match-wins semantics).
// Archive extraction unpacks .zip, .tar.gz, and .tar.bz2 into temp dirs for
// in-place scanning, with path-traversal sanitization and hard caps on
// extracted size (100 MB) and file count (10000).
//
// =========================================================================

package artifacts
