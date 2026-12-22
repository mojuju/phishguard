# AI model

`model.json` is the trained PhishGuard model, exported from the Python project:

```
py -V:3.13 tools/export_model.py
```

It reads `models/phishguard.json.gz` and writes `extension/model/model.json`.
Reload the extension afterwards (chrome://extensions > PhishGuard > reload).

Without this file the extension still works, using the security rules only.
