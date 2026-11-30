using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: System.Reflection.AssemblyTitle("AgentShield Uninstaller")]
[assembly: System.Reflection.AssemblyProduct("AgentShield")]
[assembly: System.Reflection.AssemblyVersion("1.0.0.0")]
[assembly: System.Reflection.AssemblyFileVersion("1.0.0.0")]

namespace AgentShieldInstaller
{
    static class UninstallProgram
    {
        [STAThread]
        static int Main(string[] args)
        {
            bool silent = false;
            bool purgeData = false;
            string customDir = null;

            foreach (string arg in args)
            {
                if (arg.Equals("/S", StringComparison.OrdinalIgnoreCase) ||
                    arg.Equals("/SILENT", StringComparison.OrdinalIgnoreCase))
                    silent = true;
                else if (arg.Equals("/PURGE", StringComparison.OrdinalIgnoreCase))
                    purgeData = true;
                else if (arg.StartsWith("/D=", StringComparison.OrdinalIgnoreCase))
                    customDir = arg.Substring(3).Trim('"');
            }

            string installDir = customDir ?? AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\', '/');

            if (!silent)
            {
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                DialogResult res = MessageBox.Show(
                    "Are you sure you want to uninstall AgentShield v1.0.0?\n\n" +
                    "Install directory: " + installDir + "\n\n" +
                    "Your user telemetry cache (%USERPROFILE%\\.agentshield) will be preserved unless /PURGE is specified.",
                    "Uninstall AgentShield v1.0.0",
                    MessageBoxButtons.YesNo,
                    MessageBoxIcon.Question
                );
                if (res != DialogResult.Yes) return 0;
            }

            try
            {
                // 1. Stop running AgentShield.exe processes
                foreach (Process p in Process.GetProcessesByName("AgentShield"))
                {
                    try { p.Kill(); p.WaitForExit(3000); } catch { }
                }

                // 2. Remove Desktop & Start Menu shortcuts
                string desktopLnk = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
                    "AgentShield.lnk"
                );
                if (File.Exists(desktopLnk)) File.Delete(desktopLnk);

                string startMenuDir = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.Programs),
                    "AgentShield"
                );
                if (Directory.Exists(startMenuDir)) Directory.Delete(startMenuDir, true);

                // 3. Remove HKCU Uninstall registry key
                try
                {
                    Registry.CurrentUser.DeleteSubKeyTree(
                        @"Software\Microsoft\Windows\CurrentVersion\Uninstall\AgentShield",
                        false
                    );
                }
                catch { }

                // 4. Optional user data purge
                if (purgeData)
                {
                    string cacheDir = Path.Combine(
                        Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                        ".agentshield"
                    );
                    if (Directory.Exists(cacheDir)) Directory.Delete(cacheDir, true);
                }

                // 5. Schedule removal of installDir after this process exits
                string tempBat = Path.Combine(Path.GetTempPath(), "agentshield_cleanup_" + Guid.NewGuid().ToString("N") + ".cmd");
                File.WriteAllText(tempBat,
                    "@echo off\r\n" +
                    "ping 127.0.0.1 -n 3 > nul\r\n" +
                    "rmdir /s /q \"" + installDir + "\"\r\n" +
                    "del /f /q \"%~f0\"\r\n"
                );

                ProcessStartInfo psi = new ProcessStartInfo("cmd.exe", "/c \"" + tempBat + "\"");
                psi.CreateNoWindow = true;
                psi.UseShellExecute = false;
                psi.WindowStyle = ProcessWindowStyle.Hidden;
                Process.Start(psi);

                if (!silent)
                {
                    MessageBox.Show(
                        "AgentShield v1.0.0 has been uninstalled cleanly.",
                        "Uninstallation Complete",
                        MessageBoxButtons.OK,
                        MessageBoxIcon.Information
                    );
                }
                return 0;
            }
            catch (Exception ex)
            {
                if (!silent)
                {
                    MessageBox.Show("Uninstallation error: " + ex.Message, "AgentShield Uninstaller", MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
                return 1;
            }
        }
    }
}
