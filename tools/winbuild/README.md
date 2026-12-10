# Windows build host (replaces GitHub CI for the ztna/pam line)

Host: Proxmox VM 103 `win11` (8 vCPU / 20 GB / E: BUILD 150 GB). Toolchain under `E:\build`:
Rust (msvc, rustup/cargo home on E:), Zig 0.14.1, VS Build Tools 2022 (`E:\VS\BuildTools`), .NET 8 + WiX 5 (`E:\build\dotnet-tools`), Git, gh (user login).

## Build + publish
PowerShell (as the logged-on user — gh credentials live in the user profile):

    E:\build\build.ps1 -Version 15.1.5 -Upload      # clone/pull ztna/pam, build, MSI, SHA256SUMS, upload to BSSB
    E:\build\build.ps1 -Version 15.1.5 -SkipTests   # local only, no upload

Artifacts: `E:\build\out\<version>\` (msi, agent exe, tray exe, setup exe, install.ps1, SHA256SUMS, GIT_SHA).

`-Upload` scp's the folder to BSSB as the restricted `egdeploy` user (key `E:\build\keys\bssb_ed25519`) and runs
`sudo eg-agent-package-publish windows-<version>` which verifies hashes, swaps `/usr/local/eg/var/agent-packages/windows-<line>`,
bumps `EGUARD_AGENT_INSTALL_VERSION`, restarts `eguard-agent-server` and rolls back if the download endpoints do not answer 200.

## Updating these scripts on the host
    cd E:\build\src\eguard-agent; git pull; copy tools\winbuild\build.ps1 E:\build\
