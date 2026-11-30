using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: AssemblyTitle("AgentShield Setup v1.0.0")]
[assembly: AssemblyDescription("AgentShield Enterprise AI & Endpoint Security Installer")]
[assembly: AssemblyCompany("AgentShield Security Engineering")]
[assembly: AssemblyProduct("AgentShield")]
[assembly: AssemblyVersion("1.0.0.0")]
[assembly: AssemblyFileVersion("1.0.0.0")]

namespace AgentShieldInstaller
{
    public class SetupForm : Form
    {
        private TextBox txtPath;
        private CheckBox chkDesktop;
        private CheckBox chkStartMenu;
        private CheckBox chkLaunch;
        private ProgressBar progressBar;
        private Label lblStatus;
        private Button btnInstall;
        private Button btnCancel;
        private Button btnBrowse;

        public SetupForm(string defaultPath)
        {
            Text = "AgentShield v1.0.0 Setup (Windows Release Candidate)";
            Size = new Size(560, 410);
            StartPosition = FormStartPosition.CenterScreen;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            BackColor = Color.FromArgb(10, 15, 29);
            ForeColor = Color.FromArgb(241, 245, 249);

            try { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }

            Label lblTitle = new Label
            {
                Text = "AgentShield v1.0.0 — Enterprise AI Security Control Plane",
                Font = new Font("Segoe UI", 12F, FontStyle.Bold),
                ForeColor = Color.FromArgb(16, 185, 129),
                Location = new Point(24, 20),
                Size = new Size(500, 28)
            };

            Label lblDesc = new Label
            {
                Text = "Installs AgentShield Desktop, AMOJA AI Assistant, and loopback FastAPI control plane.\n" +
                       "Standard-user installation (no administrator / UAC elevation required).\n" +
                       "Upgrades automatically preserve your existing database and .agentshield identity cache.",
                Font = new Font("Segoe UI", 9F),
                ForeColor = Color.FromArgb(148, 163, 184),
                Location = new Point(24, 52),
                Size = new Size(500, 56)
            };

            Label lblDir = new Label
            {
                Text = "Destination Folder:",
                Font = new Font("Segoe UI", 9.5F, FontStyle.Bold),
                Location = new Point(24, 118),
                Size = new Size(200, 20)
            };

            txtPath = new TextBox
            {
                Text = defaultPath,
                Location = new Point(24, 142),
                Size = new Size(410, 25),
                BackColor = Color.FromArgb(15, 23, 42),
                ForeColor = Color.White,
                BorderStyle = BorderStyle.FixedSingle
            };

            btnBrowse = new Button
            {
                Text = "Browse...",
                Location = new Point(444, 140),
                Size = new Size(80, 27),
                BackColor = Color.FromArgb(30, 41, 59),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat
            };
            btnBrowse.Click += (s, e) =>
            {
                using (FolderBrowserDialog fbd = new FolderBrowserDialog())
                {
                    fbd.SelectedPath = txtPath.Text;
                    if (fbd.ShowDialog() == DialogResult.OK)
                    {
                        txtPath.Text = Path.Combine(fbd.SelectedPath, "AgentShield");
                    }
                }
            };

            chkDesktop = new CheckBox
            {
                Text = "Create Desktop Shortcut",
                Checked = true,
                Location = new Point(24, 182),
                Size = new Size(250, 22)
            };

            chkStartMenu = new CheckBox
            {
                Text = "Create Start Menu Shortcut",
                Checked = true,
                Location = new Point(24, 208),
                Size = new Size(250, 22)
            };

            chkLaunch = new CheckBox
            {
                Text = "Launch AgentShield v1.0.0 after installation",
                Checked = true,
                Location = new Point(24, 234),
                Size = new Size(300, 22)
            };

            progressBar = new ProgressBar
            {
                Location = new Point(24, 272),
                Size = new Size(500, 22),
                Minimum = 0,
                Maximum = 100
            };

            lblStatus = new Label
            {
                Text = "Ready to install. (Code Signing: Unsigned Release Candidate)",
                Font = new Font("Segoe UI", 8.5F),
                ForeColor = Color.FromArgb(148, 163, 184),
                Location = new Point(24, 300),
                Size = new Size(500, 20)
            };

            btnInstall = new Button
            {
                Text = "Install",
                Location = new Point(344, 330),
                Size = new Size(88, 32),
                BackColor = Color.FromArgb(16, 185, 129),
                ForeColor = Color.FromArgb(10, 15, 29),
                Font = new Font("Segoe UI", 9.5F, FontStyle.Bold),
                FlatStyle = FlatStyle.Flat
            };
            btnInstall.Click += async (s, e) => await RunGuiInstallAsync();

            btnCancel = new Button
            {
                Text = "Cancel",
                Location = new Point(440, 330),
                Size = new Size(84, 32),
                BackColor = Color.FromArgb(30, 41, 59),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat
            };
            btnCancel.Click += (s, e) => Close();

            Controls.AddRange(new Control[]
            {
                lblTitle, lblDesc, lblDir, txtPath, btnBrowse,
                chkDesktop, chkStartMenu, chkLaunch,
                progressBar, lblStatus, btnInstall, btnCancel
            });
        }

        private async Task RunGuiInstallAsync()
        {
            btnInstall.Enabled = false;
            btnBrowse.Enabled = false;
            txtPath.Enabled = false;
            string target = txtPath.Text.Trim();

            try
            {
                await Task.Run(() =>
                {
                    SetupProgram.PerformInstall(
                        target,
                        chkDesktop.Checked,
                        chkStartMenu.Checked,
                        (pct, msg) =>
                        {
                            Invoke((Action)(() =>
                            {
                                progressBar.Value = Math.Min(100, Math.Max(0, pct));
                                lblStatus.Text = msg;
                            }));
                        }
                    );
                });

                MessageBox.Show(
                    "AgentShield v1.0.0 installed successfully to:\n" + target,
                    "Installation Complete",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Information
                );

                if (chkLaunch.Checked)
                {
                    string exe = Path.Combine(target, "AgentShield.exe");
                    if (File.Exists(exe))
                    {
                        Process.Start(new ProcessStartInfo(exe) { WorkingDirectory = target });
                    }
                }
                Close();
            }
            catch (Exception ex)
            {
                MessageBox.Show("Installation failed: " + ex.Message, "AgentShield Setup", MessageBoxButtons.OK, MessageBoxIcon.Error);
                btnInstall.Enabled = true;
                btnBrowse.Enabled = true;
                txtPath.Enabled = true;
            }
        }
    }

    static class SetupProgram
    {
        [STAThread]
        static int Main(string[] args)
        {
            bool silent = false;
            string defaultDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "AgentShield"
            );
            string targetDir = defaultDir;

            foreach (string arg in args)
            {
                if (arg.Equals("/S", StringComparison.OrdinalIgnoreCase) ||
                    arg.Equals("/SILENT", StringComparison.OrdinalIgnoreCase))
                    silent = true;
                else if (arg.StartsWith("/D=", StringComparison.OrdinalIgnoreCase))
                    targetDir = arg.Substring(3).Trim('"');
            }

            if (silent)
            {
                try
                {
                    PerformInstall(targetDir, true, true, (pct, msg) =>
                    {
                        File.AppendAllText(
                            Path.Combine(Path.GetTempPath(), "AgentShield-Setup-1.0.0.log"),
                            "[" + pct + "%] " + msg + Environment.NewLine
                        );
                    });
                    return 0;
                }
                catch (Exception ex)
                {
                    File.AppendAllText(
                        Path.Combine(Path.GetTempPath(), "AgentShield-Setup-1.0.0.log"),
                        "ERROR: " + ex.ToString() + Environment.NewLine
                    );
                    return 1;
                }
            }

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new SetupForm(targetDir));
            return 0;
        }

        public static void PerformInstall(
            string installDir,
            bool createDesktopShortcut,
            bool createStartMenuShortcut,
            Action<int, string> onProgress)
        {
            onProgress(5, "Stopping any running AgentShield instances...");
            foreach (Process p in Process.GetProcessesByName("AgentShield"))
            {
                try { p.Kill(); p.WaitForExit(3000); } catch { }
            }

            Directory.CreateDirectory(installDir);

            // Preserve user database across upgrades if present
            string dbPath = Path.Combine(installDir, "backend", "agentshield.db");
            string dbBackup = null;
            if (File.Exists(dbPath))
            {
                dbBackup = Path.Combine(Path.GetTempPath(), "agentshield_upgrade_db_" + Guid.NewGuid().ToString("N") + ".db");
                File.Copy(dbPath, dbBackup, true);
            }

            onProgress(15, "Extracting AgentShield v1.0.0 runtime payload...");
            Assembly asm = Assembly.GetExecutingAssembly();
            using (Stream resStream = asm.GetManifestResourceStream("payload.zip"))
            {
                if (resStream == null)
                    throw new InvalidOperationException("Embedded payload.zip resource not found.");

                using (ZipArchive archive = new ZipArchive(resStream, ZipArchiveMode.Read))
                {
                    int total = archive.Entries.Count;
                    int idx = 0;
                    foreach (ZipArchiveEntry entry in archive.Entries)
                    {
                        idx++;
                        string destPath = Path.GetFullPath(Path.Combine(installDir, entry.FullName));
                        if (!destPath.StartsWith(Path.GetFullPath(installDir), StringComparison.OrdinalIgnoreCase))
                            continue;

                        if (string.IsNullOrEmpty(entry.Name))
                        {
                            Directory.CreateDirectory(destPath);
                        }
                        else
                        {
                            Directory.CreateDirectory(Path.GetDirectoryName(destPath));
                            entry.ExtractToFile(destPath, true);
                        }

                        if (idx % 50 == 0 || idx == total)
                        {
                            int pct = 15 + (int)(70.0 * idx / Math.Max(1, total));
                            onProgress(pct, "Installing files (" + idx + " / " + total + ")...");
                        }
                    }
                }
            }

            if (dbBackup != null && File.Exists(dbBackup))
            {
                Directory.CreateDirectory(Path.GetDirectoryName(dbPath));
                File.Copy(dbBackup, dbPath, true);
                File.Delete(dbBackup);
            }

            onProgress(90, "Creating shortcuts and registering uninstaller...");
            string exePath = Path.Combine(installDir, "AgentShield.exe");
            string icoPath = Path.Combine(installDir, "resources", "app", "assets", "icon.ico");
            string uninstallExe = Path.Combine(installDir, "Uninstall-AgentShield.exe");

            if (createDesktopShortcut)
            {
                string deskLnk = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
                    "AgentShield.lnk"
                );
                CreateShortcut(deskLnk, exePath, installDir, icoPath, "AgentShield v1.0.0");
            }

            if (createStartMenuShortcut)
            {
                string smDir = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.Programs),
                    "AgentShield"
                );
                Directory.CreateDirectory(smDir);
                CreateShortcut(Path.Combine(smDir, "AgentShield.lnk"), exePath, installDir, icoPath, "AgentShield v1.0.0");
                CreateShortcut(Path.Combine(smDir, "Uninstall AgentShield.lnk"), uninstallExe, installDir, icoPath, "Uninstall AgentShield");
            }

            // Register HKCU Add/Remove Programs entry (no admin required)
            try
            {
                using (RegistryKey key = Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Uninstall\AgentShield"))
                {
                    if (key != null)
                    {
                        key.SetValue("DisplayName", "AgentShield v1.0.0");
                        key.SetValue("DisplayVersion", "1.0.0");
                        key.SetValue("Publisher", "AgentShield Security Engineering");
                        key.SetValue("InstallLocation", installDir);
                        key.SetValue("DisplayIcon", icoPath);
                        key.SetValue("UninstallString", "\"" + uninstallExe + "\"");
                        key.SetValue("NoModify", 1, RegistryValueKind.DWord);
                        key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
                    }
                }
            }
            catch { }

            onProgress(100, "Installation complete.");
        }

        private static void CreateShortcut(string lnkPath, string targetPath, string workingDir, string iconPath, string desc)
        {
            try
            {
                Type shellType = Type.GetTypeFromProgID("WScript.Shell");
                if (shellType == null) return;
                dynamic shell = Activator.CreateInstance(shellType);
                dynamic shortcut = shell.CreateShortcut(lnkPath);
                shortcut.TargetPath = targetPath;
                shortcut.WorkingDirectory = workingDir;
                shortcut.Description = desc;
                if (File.Exists(iconPath)) shortcut.IconLocation = iconPath;
                shortcut.Save();
            }
            catch { }
        }
    }
}
