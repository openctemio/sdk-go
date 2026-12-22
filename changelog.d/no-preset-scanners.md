### Security: no ready-made scanner command lines

- `PresetScanners`, `NewPresetScanner` and `ListPresetScanners` are removed from `pkg/core`. Their command lines started trivy, betterleaks, semgrep, CodeQL, slither, checkov, bandit, gosec and snyk in the scanned directory, so a repository could configure its own scan: hide results, send the scan or a login to another host, or, with checkov, run code.
- The scanner wrappers of `pkg/scanners` (removed in v0.17.0) had the same problem.

### Upgrade notes: preset scanners

- Use the scanners of the OpenCTEM sensor. If you start a scanner with `BaseScanner`, remember that it runs in the scanned directory: give it its own configuration and turn off the files it reads there, or scan only repositories you trust.
