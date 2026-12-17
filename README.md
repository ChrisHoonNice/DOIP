# DoIP Analyzer

## Requirements

- Python 3.10 or newer
- Windows or another platform supported by PyQt6

## Install and run

From this directory, run in PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python .\DOIP_Analyzer.py
```

## Tests

```powershell
python -m unittest discover -v
```

## Address editing

The Target ECU logical address can be changed while connected and is used by the
next DID read request. The Tester logical address is negotiated during DoIP
routing activation; changing it prompts for confirmation and reconnects so the
new address is applied.

Use diagnostic requests only on systems you are authorized to diagnose.
