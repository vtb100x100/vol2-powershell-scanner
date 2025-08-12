# Volatility 3 Plugin: PowerShellScanner

Scans `powershell.exe` memory for base64-encoded commands, a common TTP for in-memory execution.

## Installation
Copy `volatility3/plugins/windows/powershell_scanner.py` into your Volatility3 plugin path.

## Usage
```bash
volatility3 -f memory.raw windows.powershell_scanner.PowerShellScanner
```

## Output
- PID, process name, and a snippet of detected base64 data.

## Notes
- This plugin samples common address ranges to keep runtime low. Adjust ranges as needed.
