# Phase 14/15: Secrets Manager — einfach

Kein Extra-Windows-User. Kein LocalService nötig. Token einmal einfügen.

Produktüberblick: [README](../README.md) · [Features](features.md).

**Onboarding + Import (Keys, Naming, Seed):**  
[`sm-onboarding-and-import.md`](sm-onboarding-and-import.md)  
**Agenten:** [`agent-windows-install.md`](agent-windows-install.md) ·
[`agent-macos-install.md`](agent-macos-install.md) ·
[`agent-linux-install.md`](agent-linux-install.md)  
**Installer:** GitHub Releases → `BitwardenAgentCredentialBridge-Setup-*.exe`  
**Key-Namen:** [`sm-operational-key-naming.md`](sm-operational-key-naming.md)

## Transport

Die Bridge nutzt einen kurzlebigen Prozess mit dem festgelegten Bitwarden-SDK.
Bei fehlender SDK-Unterstützung bleibt der Zugriff gesperrt.
[Einrichtung und Lizenzhinweise](machine-operations.md).

## Setup

```bash
npm run setup:sm:wizard
# oder: npm run setup:sm -- --i-approve-sm-machine-setup
```

Windows: Token-Fenster → Access Token einfügen.  
macOS: Wizard-Fenster → Access Token einfügen (Keychain).  
Linux: zenity/kdialog oder versteckte TTY-Eingabe → Access Token (0600-Datei).  
Cloud ist Default. Self-Host nur wenn du Custom-URLs setzt (Allowlist /
Wizard).

## Lokaler Test mit synthetischen Werten

Bindings: `samples/operational/bindings-sm.json`  
Jeder Eintrag sagt klar: welches SM-Projekt + welche Key-Namen + welche Klasse.

```powershell
npm run seed:sm
```

## Start / Write / Uninstall

```powershell
npm run start:operational:sm -- --i-approve-secrets-manager-machine-resolve --alias=phq_api
npm run uninstall:sm -- --i-approve-sm-machine-uninstall
```

Produkt-Deinstall: Windows **Apps & Features**.
