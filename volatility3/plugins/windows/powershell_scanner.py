import re
from volatility3.framework import interfaces, renderers
from volatility3.plugins.windows import pslist

class PowerShellScanner(interfaces.plugins.PluginInterface):
    """Scans PowerShell processes for base64-encoded commands (common TTP)."""

    @classmethod
    def get_requirements(cls):
        return []

    def _generator(self):
        pattern = re.compile(b'FromBase64String\("([A-Za-z0-9+/=]{{8,}})"\)')
        for proc in pslist.PsList.list_processes(self.context, self.config['kernel']):
            try:
                name = proc.ImageFileName.cast("string", max_length=256)
            except Exception:
                continue
            if b"powershell.exe" in name.lower():
                # Read small windows around the PEB region via process default layer name
                layer_name = f"Process{int(proc.UniqueProcessId)}"
                if layer_name not in self.context.layers:
                    continue
                layer = self.context.layers[layer_name]
                # Sample chunks to avoid heavy reads
                for addr in range(0x100000, 0x200000, 0x10000):
                    try:
                        buf = layer.read(addr, 0x4000)
                        for m in pattern.finditer(buf):
                            snippet = m.group(1)[:60]
                            yield (0, [int(proc.UniqueProcessId), name, snippet])
                    except Exception:
                        continue

    def run(self):
        return renderers.TreeGrid(
            [("PID", int), ("Process", bytes), ("Base64 Snippet", bytes)],
            self._generator()
        )
