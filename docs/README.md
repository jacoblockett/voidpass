# VoidPass User Guide

Welcome to the VoidPass documentation. Use the table of contents below to find setup walkthroughs, command references, ruleset recipes, security architecture details, and backup workflows.

## Table of Contents

1. **[Getting Started & Core Concepts](getting-started.md)**
   - [How Semi-Stateless Password Generation Works](getting-started.md#how-semi-stateless-password-generation-works)
   - [The Built-In Default Ruleset](getting-started.md#the-built-in-default-ruleset)
   - [Address Normalization](getting-started.md#address-normalization)
   - [Interactive Prompts](getting-started.md#interactive-prompts)
   - [Master Password Input & Clipboard Safety](getting-started.md#master-password-input--clipboard-safety)
2. **[Command Reference](commands.md)**
   - [Root Derivation (`vp`)](commands.md#root-derivation-vp)
   - [Ruleset Management (`ruleset` / `rulesets`)](commands.md#ruleset-management)
   - [Site Data Management (`site`)](commands.md#site-data-management)
   - [Portability (`export` & `import`)](commands.md#portability-export--import)
   - [Duration Formats](commands.md#duration-formats)
3. **[Rulesets & Password Constraints](rulesets.md)**
   - [Built-In Default vs. Custom Rulesets](rulesets.md#built-in-default-vs-custom-rulesets)
   - [Character Sets & Presets](rulesets.md#character-sets--presets)
   - [Constraint Types](rulesets.md#constraint-types)
   - [Binding, Updating, and Deleting Rulesets](rulesets.md#binding-updating-and-deleting-rulesets)
   - [Practical Ruleset Recipes](rulesets.md#practical-ruleset-recipes)
4. **[Security, Cryptography & Local Storage](security-and-storage.md)**
   - [Zero Passwords on Disk](security-and-storage.md#zero-passwords-on-disk)
   - [Key Hierarchy & Stateless Portability](security-and-storage.md#key-hierarchy--stateless-portability)
   - [Blind Indexing & Why There Is No `list sites`](security-and-storage.md#blind-indexing--why-there-is-no-list-sites)
   - [Fixed-Size Encrypted Envelopes](security-and-storage.md#fixed-size-encrypted-envelopes)
   - [Chaff Rows & Snapshot Anti-Forensics](security-and-storage.md#chaff-rows--snapshot-anti-forensics)
   - [Operational Security Tips](security-and-storage.md#operational-security-tips)
5. **[Export, Import & Multi-Device Sync](export-and-sync.md)**
   - [Full Store Backups](export-and-sync.md#full-store-backups)
   - [Selective Exports with Chaff Padding](export-and-sync.md#selective-exports-with-chaff-padding)
   - [Sharing Rulesets Only](export-and-sync.md#sharing-rulesets-only)
   - [Blind Merging & Conflict Resolution](export-and-sync.md#blind-merging--conflict-resolution)
   - [Multi-Device Workflows](export-and-sync.md#multi-device-workflows)

---

Looking for installation steps and a quick overview? Return to the [README](../README.md).
