# Installing VoidPass

If you want to run `vp` (or `vp.exe`) directly as a portable binary from this folder, you can skip these instructions.

## Windows

1. Right-click the downloaded `.zip` file and select **Extract All**.
2. Open the extracted folder and double-click `install.bat`.
3. If Windows shows a SmartScreen warning, click **More info**, then **Run anyway**.
4. Wait for the window to say installation is complete, then press any key to close it.
5. Open a new terminal (Command Prompt or PowerShell) and run `vp`.

## macOS

1. Double-click the downloaded `.tar.gz` file to extract it.
2. Open **Terminal**.
3. Type `sh ` (with a space after `sh`), drag `install.sh` from the extracted folder into the Terminal window, and press **Enter**.
4. Open a new Terminal window (or run the `source` command printed by the installer) and run `vp`.

## Linux

1. Extract the downloaded `.tar.gz` archive (right-click -> **Extract Here**, or run `tar -xzf vp_*.tar.gz`).
2. Open a terminal in the extracted folder and run:
   ```sh
   ./install.sh
   ```
3. Open a new terminal (or run the `source` command printed by the installer) and run `vp`.
