# LucidWall

Pare-feu applicatif interactif en mode **default-deny** pour Windows, conçu pour être **simple à comprendre**, **rapide** et **sûr**.

Construit en **Rust** (daemon + WFP User-Mode) et **Tauri v2 + React + TypeScript** (interface inspirée de **LucidUI**).

## Fonctionnalités

- **Séparation Fast-Path / Slow-Path** : décisions en RAM (`~2–3 µs`) sans accès disque, réseau ni blocage UI.
- **Ordre de priorité déterministe** : Deny explicite → Allow explicite → Allow origine (`*`) → Allow OS strict → Prompt / Fail-Closed (ou Fail-Open en mode `Observer` / `Pause`).
- **Identité & signatures Windows** : `QueryFullProcessImageNameW`, cache `SHA-256`, vérification `WinVerifyTrust`, détection des exécutables `first-seen`.
- **WFP User-Mode dynamique** : session `FWPM_SESSION_FLAG_DYNAMIC` (IPv4 & IPv6), sublayer dédié, anti-loopback et auto-exclusion du daemon (`FWPM_CONDITION_ALE_APP_ID`).
- **Persistance & intégrité** : SQLite en mode **WAL** + manifeste local `rules.db.sha256` vérifié au démarrage.
- **Sécurité IPC** : Named Pipe `\\.\pipe\lucidwall-ipc` protégé par DACL stricte (`SYSTEM`, `Administrators`, propriétaire).
- **App desktop complète** : System Tray (arrière-plan), instance unique, popup d'alerte custom, icônes réelles `.exe`, mode & démarrage Windows persistants, **auto-updater** signé Ed25519 via GitHub Releases.

## Architecture (Monorepo)

```text
LucidWall/
├── Cargo.toml                  # Workspace Rust
├── crates/
│   ├── shared-types/           # Schéma de règles, IPC, modes, priorité déterministe
│   ├── wfp-adapter/            # Adaptateur filtrage WFP (mock dev + user-mode dynamique)
│   └── core-daemon/            # Fast-Path RAM, SQLite WAL, identité, DNS, IPC, observateur
├── ui-tauri/                   # Interface React + Vite + TypeScript + Tauri v2
│   └── src-tauri/              # Pont IPC, Tray, Single-Instance, Popup, Updater
└── scripts/                    # start-dev.bat, start-ui.bat, kill-switch.ps1, release.bat…
```

## Développement

### Prérequis
- **Node.js** 20+
- **Rust** (`rustup`)

### Lancer en dev
```powershell
# Lancer le daemon (mode Observer, sans filtre WFP actif) + interface Tauri
.\scripts\start-ui.bat

# Ou uniquement l'interface dans le navigateur (avec sélecteur Démo / Réel)
cd ui-tauri
npm install
npm run dev

# Tests Rust
cargo test --workspace
```

### Scripts utiles
- `scripts\kill-switch.ps1 -Mode bypass` : bascule d'urgence en mode Pause.
- `scripts\query-ipc.ps1 -Command status|flows|rules` : interroger le daemon en live.
- `scripts\install-service.ps1` : installer `core-daemon` en Service Windows (`LocalSystem`).
- `scripts\uninstall-rollback.ps1` : arrêt propre et rollback réseau.
- `scripts\build-release.ps1` : compiler la release standalone + installeur NSIS.
- `scripts\release.bat` : publier une nouvelle version via GitHub Actions.

## Auteur

Créé par **AnthonyLSC** ([anthonylsc888](https://github.com/anthonylsc888) · [anthonylsc.fr](https://anthonylsc.fr)).

## Licence

Ce projet est distribué sous licence **MIT** — voir le fichier [LICENSE](LICENSE).

Vous êtes libre d'utiliser, modifier et redistribuer ce logiciel, à condition de conserver la mention de copyright et d'attribution de l'auteur (**AnthonyLSC / anthonylsc888**).
