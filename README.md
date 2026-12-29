# VexShield

**One scan. Full visibility into what every AI app on your PC can actually reach.**

Camera. Microphone. Files. Background processes. Network. Suspicious activity you didn't know about.

Local-first. No data leaves your machine. Built for the Vex ecosystem.

**Live site:** [https://robinnnn0101-ship-it.github.io/vexhield/](https://robinnnn0101-ship-it.github.io/vexhield/) (enable Pages if needed — see below)

## What it does

- Detects running AI apps & agents (ChatGPT, Claude, Cursor, Ollama, LM Studio, Copilot, local models, etc.)
- Shows open files each process can touch
- Lists active network connections
- Flags potential camera / mic / sensitive file access
- Risk scoring (high / medium)
- One-shot scan + live watch mode
- JSON export for automation

## Quick start

```bash
git clone https://github.com/robinnnn0101-ship-it/vexhield.git
cd vexhield
pip install -r requirements.txt
python vexhield.py scan
```

Save report:
```bash
python vexhield.py scan --save report.json
```

Live watch:
```bash
python vexhield.py watch
```

## GitHub Pages

Site files are in `/docs`. To publish:

1. Repo → Settings → Pages
2. Source: Deploy from a branch
3. Branch: `main` / `/docs`
4. Save

Page will be at: https://robinnnn0101-ship-it.github.io/vexhield/

The site includes a working report viewer — drop any `report.json` from the scanner and it renders the results.

## Phone support

Android: run via Termux (install Python + psutil) or use ADB to pull process lists and feed into the scanner.
iOS: limited due to sandbox; use Shortcuts + local analysis where possible.

## Power features

- Signature database (`data/ai_signatures.json`) — extend with your own AI tools
- Sensitive path detection (.ssh, .aws, Documents, credentials, .env)
- Platform-aware (Windows / Linux / macOS)
- Rich terminal UI
- Designed to be extended with kernel-level hooks, eBPF, or quantum-resistant attestation later

## Security notes

- Requires appropriate permissions to read process open files / connections (run as admin/root for full visibility on some systems)
- All analysis is local
- Review open-file samples carefully — AI apps can index large directories

## Roadmap

- Browser extension fingerprinting
- Mobile companion app
- Baseline diffing
- Integration with Vexlore Wallet / QuantumArmor for signed reports
- Real-time permission revocation suggestions

---

VexShield — see what your AI tools can actually touch before they do.
