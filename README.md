# RECOMBO
ReconScript uses multiple tools and gives you the final result to make things easier for you and save you time.

## Requirements

- Python 3.8+
- `PyYAML` (`pip install -r requirements.txt`)
- Optional: external recon tools (`subfinder`, `amass`, `dnsx`, `httpx`, `ffuf`, `nuclei`, `gau`, `katana`, `arjun`, etc.). Stages whose tool is missing are skipped with a warning.

## Configuration

Copy the example configuration and fill in any API keys or paths you need:

```bash
cp config.yaml.example config.yaml
```

`recon.py` loads `config.yaml` from the repository directory by default (override with `--config`). Wordlist paths in `config.yaml.example` reference a sibling `recon-main` data directory; adjust them if your wordlists live elsewhere.

## Usage

Main orchestrator (`recon.py`):

```bash
python3 recon.py --config config.yaml -d example.com
python3 recon.py -d example.com --only subdomains --no-notify
python3 recon.py -l domains.txt --force
python3 recon.py --help
```

Do not run `recon.py` as root unless `ALLOW_ROOT=1` is set.
