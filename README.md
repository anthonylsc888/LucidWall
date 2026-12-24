# LucidWall

Pare-feu applicatif interactif en mode **default-deny** pour Windows.

## Architecture (Monorepo)

```text
LucidWall/
├── Cargo.toml                  # Workspace Rust
├── crates/
│   ├── shared-types/           # Schéma de règles, IPC, modes, priorité déterministe
│   ├── wfp-adapter/            # Abstraction filtrage WFP (mock dev + squelette user-mode)
│   └── core-daemon/            # Fast-Path RAM, garde-fous anti-casse, Kill-Switch, IPC
├── ui-tauri/                   # Interface React + Vite + TypeScript (prête pour Tauri v2)
│   └── src-tauri/              # Configuration Tauri v2
└── scripts/
    └── kill-switch.ps1         # Bascule d'urgence en mode Audit / Bypass
```

## Garde-fous obligatoires (Étape 0)

- **Séparation Fast-Path / Slow-Path** : lookup RAM uniquement sur `(sha256, target, port, proto)` puis `(sha256, *)`. Zéro appel disque, réseau ou UI sur le chemin critique.
- **Ordre de priorité déterministe** :
  1. Deny explicite `(sha256, destination)`
  2. Allow explicite `(sha256, destination)`
  3. Allow origine `(sha256, *)`
  4. Allow OS strict (binaire critique vérifié + chemin système protégé)
  5. Prompt / Fail-Closed (ou Fail-Open explicite en mode `Audit` / `Bypass`)
- **Fail-safe de démarrage** : le service démarre en `Audit` tant que le cache de règles, la base SQLite WAL et l'IPC ne sont pas prêts.
- **Anti-boucle** : exclusion explicite du daemon et de la boucle locale (`127.0.0.1`, `::1`).
- **Kill-Switch** : bascule immédiate via `scripts/kill-switch.ps1 -Mode bypass` ou `-Mode audit`.

## Prérequis de développement

- **Node.js** 20+ (installé : v24.18.0)
- **Rust** (`rustup`) — à installer pour compiler le workspace Rust et Tauri v2 :
  ```powershell
  winget install Rustlang.Rustup
  ```

## Commandes rapides

```powershell
# Interface UI (mode dev navigateur avec données simulées)
cd ui-tauri
npm install
npm run dev

# Build / tests Rust (après installation de rustup)
cargo test --workspace
cargo run -p core-daemon -- --mode audit

# Kill-Switch d'urgence
./scripts/kill-switch.ps1 -Mode bypass
```
