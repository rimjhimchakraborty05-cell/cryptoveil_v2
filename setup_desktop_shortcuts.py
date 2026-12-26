import os
import subprocess
from pathlib import Path


def create_shortcuts():
    root_dir = Path(__file__).resolve().parent
    installed_exe = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "CryptoVeil" / "CryptoVeilDesktop.exe"
    staged_exe = root_dir / "build" / "staging" / "CryptoVeil" / "CryptoVeilDesktop.exe"
    dev_exe = root_dir / "native_hosts" / "bin" / "CryptoVeilDesktop.exe"

    if installed_exe.exists():
        target_path = str(installed_exe)
        ico_path = str(installed_exe.parent / "cryptoveil.ico")
    elif staged_exe.exists():
        target_path = str(staged_exe)
        ico_path = str(staged_exe.parent / "cryptoveil.ico")
    elif dev_exe.exists():
        target_path = str(dev_exe)
        ico_path = str(root_dir / "cryptoveil.ico")
    else:
        raise FileNotFoundError("No compiled CryptoVeilDesktop.exe found. Build release staging first.")

    ps_script = f"""
    $ws = New-Object -ComObject WScript.Shell
    $targets = @()
    $desktop = [Environment]::GetFolderPath('Desktop')
    if ($desktop -and (Test-Path $desktop -ErrorAction SilentlyContinue)) {{ $targets += $desktop }}
    $userDesktop = "$env:USERPROFILE\\Desktop"
    if (Test-Path $userDesktop -ErrorAction SilentlyContinue) {{ $targets += $userDesktop }}
    foreach ($dir in ($targets | Select-Object -Unique)) {{
        try {{
            $scPath = Join-Path $dir 'CryptoVeil.lnk'
            $sc = $ws.CreateShortcut($scPath)
            $sc.TargetPath = "{target_path}"
            $sc.Arguments = ''
            $sc.WorkingDirectory = "{str(Path(target_path).parent)}"
            $sc.IconLocation = "{ico_path},0"
            $sc.Description = "CryptoVeil v2 - Real-Time Security Operations Desktop Application"
            $sc.Save()
        }} catch {{}}
    }}
    """
    subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_script], capture_output=True, text=True, timeout=5)


if __name__ == "__main__":
    create_shortcuts()
