using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace Optimizer {
    public sealed partial class MainForm {
        enum DiagViewMode { All, Critical, AutoFixable, Fixed, Telemetry, Essentials, Fleet, RuntimeLog }

        TabPage diagnosticsTab;
        ToolStripMenuItem trayDiagnostics;
        CardPanel _diagActionCard, _diagListCard, _diagDetailCard;
        StatTile _diagScoreTile, _diagFoundTile, _diagFixedTile, _diagSelfHealTile;
        FluentLabel _diagActionCap, _diagStatus, _diagListCap, _diagCount, _diagDetailCap, _diagDetailBody, _diagMetricsLbl;
        FluentButton _diagScanBtn, _diagFastScanBtn, _diagAutoFixBtn, _diagDefinitiveRepairBtn, _diagDryRunBtn, _diagFixSelectedBtn, _diagRollbackBtn, _diagExportBtn, _diagWebServerBtn, _diagFleetScanBtn, _diagEssentialsBtn, _diagProfilesBtn, _diagDnsBenchBtn, _diagScheduleBtn, _diagFixSingleBtn, _diagClearRuntimeBtn;
        LinkLabel _diagFilterAll, _diagFilterCrit, _diagFilterAuto, _diagFilterFixed, _diagFilterTelemetry, _diagFilterEssentials, _diagFilterFleet, _diagFilterRuntime, _diagToggleSelect;
        TextBox _diagSearch;
        BusyBar _diagBusy;
        FaultList _diagFaultList;
        MoonList _diagRuntimeList;

        DiagnosticReport _diagLastReport;
        FleetReport _diagLastFleetReport;
        OsEssentialsReport _diagLastEssentials;
        EmbeddedDashboardServer _embeddedServer;
        readonly List<FaultFinding> _diagAllFindings = new List<FaultFinding>();
        CancellationTokenSource _diagCts;
        DiagViewMode _diagMode = DiagViewMode.All;
        bool _diagBusyFlag, _diagLayingOut;
        System.Windows.Forms.Timer _diagMetricsTimer;

        void InitDiagnosticsUi()
        {
            diagnosticsTab = new TabPage
            {
                Name = "diagnosticsTab",
                BackColor = cleanerTab.BackColor,
                ForeColor = cleanerTab.ForeColor,
                Padding = cleanerTab.Padding,
                UseVisualStyleBackColor = false,
                AutoScroll = true,
                Text = T("diagTab", "Auto-Repair")
            };
            diagnosticsTab.SuspendLayout();

            Font btnFont = Typography.Get(9.5f, Typography.Weight.Regular);

            // Summary StatTiles
            _diagScoreTile = new StatTile { Caption = "Health Score", Value = "—", ValueTone = LabelTone.Accent };
            _diagFoundTile = new StatTile { Caption = "Active Faults", Value = "0", ValueTone = LabelTone.Primary };
            _diagFixedTile = new StatTile { Caption = "Auto-Fixed", Value = "0", ValueTone = LabelTone.Success };
            _diagSelfHealTile = new StatTile { Caption = "Runtime Self-Heals", Value = SelfHealingEngine.TotalAutoHeals.ToString(CultureInfo.InvariantCulture), ValueTone = LabelTone.Accent };
            diagnosticsTab.Controls.AddRange(new Control[] { _diagScoreTile, _diagFoundTile, _diagFixedTile, _diagSelfHealTile });

            // Action & Controls Card
            _diagActionCard = NewCard(diagnosticsTab);
            _diagActionCap = NewLabel(_diagActionCard, 11f, Typography.Weight.Semibold, LabelTone.Primary);
            _diagStatus = NewLabel(_diagActionCard, 9.5f, Typography.Weight.Regular, LabelTone.Secondary);
            _diagStatus.AutoEllipsis = true;
            _diagBusy = new BusyBar();
            _diagScanBtn = new FluentButton { Kind = ButtonKind.Primary, Font = btnFont };
            _diagFastScanBtn = new FluentButton { Kind = ButtonKind.Standard, Font = btnFont };
            _diagAutoFixBtn = new FluentButton { Kind = ButtonKind.Primary, Font = btnFont, Enabled = false };
            _diagDefinitiveRepairBtn = new FluentButton { Kind = ButtonKind.Primary, Font = btnFont };
            _diagDryRunBtn = new FluentButton { Kind = ButtonKind.Standard, Font = btnFont, Enabled = false };
            _diagFixSelectedBtn = new FluentButton { Kind = ButtonKind.Standard, Font = btnFont, Enabled = false };
            _diagRollbackBtn = new FluentButton { Kind = ButtonKind.Standard, Font = btnFont, Enabled = false };
            _diagExportBtn = new FluentButton { Kind = ButtonKind.Standard, Font = btnFont, Enabled = false };
            _diagWebServerBtn = new FluentButton { Kind = ButtonKind.Standard, Font = btnFont };
            _diagFleetScanBtn = new FluentButton { Kind = ButtonKind.Standard, Font = btnFont };
            _diagEssentialsBtn = new FluentButton { Kind = ButtonKind.Standard, Font = btnFont };
            _diagProfilesBtn = new FluentButton { Kind = ButtonKind.Standard, Font = btnFont };
            _diagDnsBenchBtn = new FluentButton { Kind = ButtonKind.Standard, Font = btnFont };
            _diagScheduleBtn = new FluentButton { Kind = ButtonKind.Standard, Font = btnFont };
            _diagActionCard.Controls.AddRange(new Control[] { _diagBusy, _diagScanBtn, _diagFastScanBtn, _diagAutoFixBtn, _diagDefinitiveRepairBtn, _diagDryRunBtn, _diagFixSelectedBtn, _diagRollbackBtn, _diagExportBtn, _diagWebServerBtn, _diagFleetScanBtn, _diagEssentialsBtn, _diagProfilesBtn, _diagDnsBenchBtn, _diagScheduleBtn });

            // Findings / Telemetry / Essentials / Fleet / Runtime Log Card
            _diagListCard = NewCard(diagnosticsTab);
            _diagListCap = NewLabel(_diagListCard, 11f, Typography.Weight.Semibold, LabelTone.Primary);
            _diagCount = NewLabel(_diagListCard, 9f, Typography.Weight.Regular, LabelTone.Secondary);
            _diagCount.TextAlign = ContentAlignment.MiddleRight;
            _diagFilterAll = NewLink(_diagListCard);
            _diagFilterCrit = NewLink(_diagListCard);
            _diagFilterAuto = NewLink(_diagListCard);
            _diagFilterFixed = NewLink(_diagListCard);
            _diagFilterTelemetry = NewLink(_diagListCard);
            _diagFilterEssentials = NewLink(_diagListCard);
            _diagFilterFleet = NewLink(_diagListCard);
            _diagFilterRuntime = NewLink(_diagListCard);
            _diagToggleSelect = NewLink(_diagListCard);
            _diagSearch = new TextBox { Font = Typography.Get(10f, Typography.Weight.Regular) };
            _diagMetricsLbl = NewLabel(_diagListCard, 9f, Typography.Weight.Regular, LabelTone.Secondary);
            _diagMetricsLbl.Visible = false;
            _diagClearRuntimeBtn = new FluentButton { Kind = ButtonKind.Standard, Font = btnFont, Visible = false };
            _diagFaultList = new FaultList();
            _diagRuntimeList = new MoonList { IntegralHeight = false, Font = Typography.Get(9.5f, Typography.Weight.Regular), Visible = false };
            _diagListCard.Controls.AddRange(new Control[] { _diagSearch, _diagClearRuntimeBtn, _diagFaultList, _diagRuntimeList });

            // Detail Inspector Card
            _diagDetailCard = NewCard(diagnosticsTab);
            _diagDetailCap = NewLabel(_diagDetailCard, 10.5f, Typography.Weight.Semibold, LabelTone.Primary);
            _diagDetailBody = NewLabel(_diagDetailCard, 9.5f, Typography.Weight.Regular, LabelTone.Secondary);
            _diagFixSingleBtn = new FluentButton { Kind = ButtonKind.Primary, Font = btnFont, Enabled = false };
            _diagDetailCard.Controls.Add(_diagFixSingleBtn);

            // Wire events
            _diagScanBtn.Click += async (s, e) => await RunDiagnosticsScanAsync(fastMode: false);
            _diagFastScanBtn.Click += async (s, e) => await RunDiagnosticsScanAsync(fastMode: true);
            _diagAutoFixBtn.Click += async (s, e) => await RunAutoFixAllSafeAsync(dryRun: false);
            _diagDefinitiveRepairBtn.Click += async (s, e) => await RunDefinitiveFullRepairAsync();
            _diagDryRunBtn.Click += async (s, e) => await RunAutoFixAllSafeAsync(dryRun: true);
            _diagFixSelectedBtn.Click += async (s, e) => await RunFixSelectedAsync();
            _diagFixSingleBtn.Click += async (s, e) => await RunFixSingleAsync();
            _diagRollbackBtn.Click += (s, e) => RunRollbackLastFix();
            _diagExportBtn.Click += (s, e) => ExportDiagnosticsReport();
            _diagWebServerBtn.Click += (s, e) => ToggleEmbeddedDashboardServer();
            _diagFleetScanBtn.Click += async (s, e) => await RunFleetOrchestrationDialogAsync();
            _diagEssentialsBtn.Click += async (s, e) => await RunOsEssentialsAdvisorAsync();
            _diagProfilesBtn.Click += async (s, e) => await RunOneClickProfileDialogAsync();
            _diagDnsBenchBtn.Click += async (s, e) => await RunDnsBenchmarkDialogAsync();
            _diagScheduleBtn.Click += (s, e) => RunMaintenanceSchedulerDialog();
            _diagClearRuntimeBtn.Click += (s, e) => { SelfHealingEngine.ClearIncidents(); RefreshDiagnosticsRuntimeList(); UpdateDiagnosticsStats(); };

            _diagFilterAll.LinkClicked += (s, e) => SetDiagViewMode(DiagViewMode.All);
            _diagFilterCrit.LinkClicked += (s, e) => SetDiagViewMode(DiagViewMode.Critical);
            _diagFilterAuto.LinkClicked += (s, e) => SetDiagViewMode(DiagViewMode.AutoFixable);
            _diagFilterFixed.LinkClicked += (s, e) => SetDiagViewMode(DiagViewMode.Fixed);
            _diagFilterTelemetry.LinkClicked += (s, e) => SetDiagViewMode(DiagViewMode.Telemetry);
            _diagFilterEssentials.LinkClicked += (s, e) => SetDiagViewMode(DiagViewMode.Essentials);
            _diagFilterFleet.LinkClicked += (s, e) => SetDiagViewMode(DiagViewMode.Fleet);
            _diagFilterRuntime.LinkClicked += (s, e) => SetDiagViewMode(DiagViewMode.RuntimeLog);
            _diagToggleSelect.LinkClicked += (s, e) =>
            {
                bool anyUnchecked = _diagFaultList.Items.Any(i => i.CanAutoFix && !i.Selected);
                _diagFaultList.SetAllChecked(anyUnchecked);
            };

            _diagSearch.TextChanged += (s, e) => ApplyDiagnosticsFilter();
            _diagFaultList.SelectionChanged += (s, e) => UpdateDiagnosticsDetail();
            _diagFaultList.CheckedChanged += (s, e) => UpdateDiagnosticsButtons();
            _diagFaultList.ItemActivated += async (s, f) => { if (f != null && f.CanAutoFix && !_diagBusyFlag) await RunFixSingleAsync(); };

            SelfHealingEngine.HealthChanged += OnSelfHealingHealthChanged;

            _diagMetricsTimer = new System.Windows.Forms.Timer { Interval = 4000 };
            _diagMetricsTimer.Tick += (s, e) => { if (diagnosticsTab.Visible && _diagMode == DiagViewMode.RuntimeLog) UpdateProcessMetricsLabel(); };
            _diagMetricsTimer.Start();

            // Insert tab right after Registry Fixer (or before Options)
            int at = tabCollection.TabPages.IndexOf(registryFixerTab);
            if (at < 0) at = tabCollection.TabPages.Count - 2;
            List<TabPage> tail = new List<TabPage>();
            if (at >= 0)
            {
                for (int i = tabCollection.TabPages.Count - 1; i > at; i--)
                {
                    tail.Insert(0, tabCollection.TabPages[i]);
                    tabCollection.TabPages.RemoveAt(i);
                }
            }
            tabCollection.TabPages.Add(diagnosticsTab);
            foreach (TabPage page in tail) tabCollection.TabPages.Add(page);

            // Add tray shortcut
            trayDiagnostics = new ToolStripMenuItem
            {
                Name = "trayDiagnostics",
                Text = T("diagTab", "Auto-Repair"),
                Font = trayRegistry.Font,
                ForeColor = trayRegistry.ForeColor,
                Size = trayRegistry.Size,
                Tag = SidebarNav.Glyph.AutoRepair,
                ShowShortcutKeys = true
            };
            trayDiagnostics.Click += (s, e) =>
            {
                if (tabCollection.TabPages.Contains(diagnosticsTab)) tabCollection.SelectedTab = diagnosticsTab;
                RestoreWindow();
            };
            int trayIdx = launcherMenu.Items.IndexOf(trayRegistry);
            if (trayIdx >= 0) launcherMenu.Items.Insert(trayIdx + 1, trayDiagnostics);
            else launcherMenu.Items.Insert(0, trayDiagnostics);

            FormClosed += (s, e) =>
            {
                SelfHealingEngine.HealthChanged -= OnSelfHealingHealthChanged;
                if (_embeddedServer != null) { _embeddedServer.Dispose(); _embeddedServer = null; }
                if (_diagCts != null) { _diagCts.Cancel(); _diagCts.Dispose(); _diagCts = null; }
                if (_diagMetricsTimer != null) { _diagMetricsTimer.Stop(); _diagMetricsTimer.Dispose(); _diagMetricsTimer = null; }
                SelfHealingEngine.Shutdown();
            };

            diagnosticsTab.ResumeLayout(false);
            diagnosticsTab.Layout += (s, e) => LayoutDiagnosticsTab();
            UpdateDiagnosticsButtons();
            UpdateDiagnosticsDetail();
        }

        void OnSelfHealingHealthChanged(object sender, EventArgs e)
        {
            UI(() =>
            {
                UpdateDiagnosticsStats();
                if (_diagMode == DiagViewMode.RuntimeLog) RefreshDiagnosticsRuntimeList();
            });
        }

        void RefreshDiagnosticsStrings()
        {
            if (diagnosticsTab == null) return;
            diagnosticsTab.Text = T("diagTab", "Auto-Repair");
            if (trayDiagnostics != null) trayDiagnostics.Text = diagnosticsTab.Text;

            _diagScoreTile.Caption = T("diagHealthScore", "Health Score");
            _diagFoundTile.Caption = T("diagActiveFaults", "Active Faults");
            _diagFixedTile.Caption = T("diagAutoFixed", "Auto-Fixed");
            _diagSelfHealTile.Caption = T("diagSelfHeals", "Runtime Self-Heals");

            _diagActionCap.Text = T("diagEngineCap", "Failure Detection & Automatic Bug-Fixing Engine");
            if (!_diagBusyFlag && _diagLastReport == null)
            {
                _diagStatus.Text = T("diagIdleStatus", "Run a deep system scan to detect Windows & Optimizer faults and repair them automatically with rollback checkpoints.");
            }
            _diagScanBtn.Text = _diagBusyFlag ? T("diagCancel", "Cancel") : T("diagScanNow", "Scan System");
            _diagFastScanBtn.Text = T("diagFastScan", "Fast Scan");
            _diagAutoFixBtn.Text = T("diagAutoFixAll", "Auto-Fix Safe Issues");
            _diagDefinitiveRepairBtn.Text = T("diagDefinitiveRepair", "Definitive Full Repair");
            _diagDryRunBtn.Text = T("diagDryRun", "Simulate Fix");
            _diagFixSelectedBtn.Text = T("diagFixSelected", "Fix Selected");
            _diagRollbackBtn.Text = T("diagRollback", "Rollback Last Fix");
            _diagExportBtn.Text = T("diagExport", "Export Report");
            _diagWebServerBtn.Text = (_embeddedServer != null && _embeddedServer.IsRunning)
                ? T("diagStopWebApi", "Stop Web API")
                : T("diagStartWebApi", "Start Web API");
            _diagFleetScanBtn.Text = T("diagFleetScan", "Fleet Scan");
            _diagEssentialsBtn.Text = T("diagOsEssentials", "OS Essentials");
            _diagProfilesBtn.Text = T("diagProfiles", "1-Click Profiles");
            _diagDnsBenchBtn.Text = T("diagDnsBench", "DNS Benchmark");
            _diagScheduleBtn.Text = T("diagSchedule", "Auto-Schedule");
            _diagFixSingleBtn.Text = T("diagFixThis", "Fix This Issue");
            _diagClearRuntimeBtn.Text = T("diagClearHistory", "Clear History");

            _diagListCap.Text = _diagMode == DiagViewMode.RuntimeLog
                ? T("diagRuntimeCap", "Runtime Self-Healing & Watchdog Log")
                : (_diagMode == DiagViewMode.Telemetry
                    ? T("diagTelemetryCap", "Parallel Probe Execution Telemetry")
                    : (_diagMode == DiagViewMode.Essentials
                        ? T("diagEssentialsCap", "OS Essential Apps & System Readiness Advisor")
                        : (_diagMode == DiagViewMode.Fleet
                            ? T("diagFleetCap", "Multi-OS Remote Fleet Orchestrator")
                            : T("diagFindingsCap", "Detected System & Application Faults"))));
            _diagFilterAll.Text = T("diagFilterAll", "All");
            _diagFilterCrit.Text = T("diagFilterCritical", "Critical");
            _diagFilterAuto.Text = T("diagFilterAutoFix", "Auto-Fixable");
            _diagFilterFixed.Text = T("diagFilterFixed", "Fixed");
            _diagFilterTelemetry.Text = T("diagFilterTelemetry", "Telemetry");
            _diagFilterEssentials.Text = T("diagFilterEssentials", "OS Essentials");
            _diagFilterFleet.Text = T("diagFilterFleet", "Fleet");
            _diagFilterRuntime.Text = T("diagFilterRuntime", "Runtime Self-Healing");
            _diagToggleSelect.Text = T("diagSelectAll", "Toggle selection");

            SetCue(_diagSearch, T("diagSearchCue", "Filter faults by title, rule, or cause..."));
            _diagFaultList.EmptyText = _diagLastReport == null
                ? T("diagEmptyBeforeScan", "Click \"Scan System\" to run 48 parallel capability-gated probes across your OS and Optimizer.")
                : T("diagEmptyHealthy", "No faults match this filter. Your system looks healthy!");

            _diagDetailCap.Text = T("diagDetailsCap", "Fault Root-Cause & Remediation Inspector");
            UpdateDiagnosticsDetail();
            LayoutDiagnosticsTab();
        }

        void SetDiagViewMode(DiagViewMode mode)
        {
            _diagMode = mode;
            bool listView = mode == DiagViewMode.RuntimeLog || mode == DiagViewMode.Telemetry || mode == DiagViewMode.Essentials || mode == DiagViewMode.Fleet;
            _diagFaultList.Visible = !listView;
            _diagToggleSelect.Visible = !listView;
            _diagSearch.Visible = !listView;
            _diagRuntimeList.Visible = listView;
            _diagMetricsLbl.Visible = listView;
            _diagClearRuntimeBtn.Visible = mode == DiagViewMode.RuntimeLog;

            _diagListCap.Text = mode == DiagViewMode.RuntimeLog
                ? T("diagRuntimeCap", "Runtime Self-Healing & Watchdog Log")
                : (mode == DiagViewMode.Telemetry
                    ? T("diagTelemetryCap", "Parallel Probe Execution Telemetry")
                    : (mode == DiagViewMode.Essentials
                        ? T("diagEssentialsCap", "OS Essential Apps & System Readiness Advisor")
                        : (mode == DiagViewMode.Fleet
                            ? T("diagFleetCap", "Multi-OS Remote Fleet Orchestrator")
                            : T("diagFindingsCap", "Detected System & Application Faults"))));

            if (mode == DiagViewMode.RuntimeLog)
            {
                RefreshDiagnosticsRuntimeList();
                UpdateProcessMetricsLabel();
            }
            else if (mode == DiagViewMode.Telemetry)
            {
                RefreshDiagnosticsTelemetryList();
            }
            else if (mode == DiagViewMode.Essentials)
            {
                if (_diagLastEssentials == null) _diagLastEssentials = OsEssentialsAdvisor.AnalyzeCurrentOs();
                RefreshDiagnosticsEssentialsList();
            }
            else if (mode == DiagViewMode.Fleet)
            {
                RefreshDiagnosticsFleetList();
            }
            else
            {
                ApplyDiagnosticsFilter();
            }
            LayoutDiagnosticsTab();
        }

        void RefreshDiagnosticsEssentialsList()
        {
            if (_diagRuntimeList == null) return;
            _diagRuntimeList.BeginUpdate();
            _diagRuntimeList.Items.Clear();
            if (_diagLastEssentials == null || _diagLastEssentials.Apps == null || _diagLastEssentials.Apps.Count == 0)
            {
                _diagMetricsLbl.Text = T("diagEssentialsHint", "Click \"OS Essentials\" to inspect any OS and list all required apps & runtimes.");
                _diagRuntimeList.Items.Add(T("diagNoEssentials", "No OS essentials analysis executed yet."));
                _diagCount.Text = "0 apps";
            }
            else
            {
                _diagMetricsLbl.Text = string.Format(CultureInfo.InvariantCulture,
                    "OS: {0} ({1})  |  Pkg: {2}  |  Readiness: {3}% ({4}/{5} installed, {6} critical missing)",
                    _diagLastEssentials.PlatformFamily, _diagLastEssentials.Architecture, _diagLastEssentials.PackageManager,
                    _diagLastEssentials.ReadinessScore, _diagLastEssentials.InstalledCount, _diagLastEssentials.TotalEssentials,
                    _diagLastEssentials.MissingCriticalCount);
                foreach (OsEssentialApp app in _diagLastEssentials.Apps)
                {
                    string tag = app.Installed ? "[INSTALLED]" : "[MISSING]";
                    string tail = app.Installed ? app.DetectedVia : ("Install: " + app.InstallCommand);
                    _diagRuntimeList.Items.Add(string.Format(CultureInfo.InvariantCulture,
                        "{0} ({1}) {2} [{3}] — {4} | {5}",
                        tag, app.Priority, app.Name, app.Category, app.WhyNeeded, tail));
                }
                _diagCount.Text = string.Format(CultureInfo.InvariantCulture, "{0}/{1} ready", _diagLastEssentials.InstalledCount, _diagLastEssentials.TotalEssentials);
            }
            _diagRuntimeList.EndUpdate();
        }

        async Task RunOsEssentialsAdvisorAsync()
        {
            if (_diagBusyFlag) return;
            string selectedOs = "auto";
            using (Form dlg = new Form())
            {
                Palette pal = ThemeManager.Current;
                dlg.Text = T("diagEssentialsCap", "OS Essential Apps & System Readiness Advisor");
                dlg.StartPosition = FormStartPosition.CenterParent;
                dlg.FormBorderStyle = FormBorderStyle.FixedDialog;
                dlg.MaximizeBox = false;
                dlg.MinimizeBox = false;
                dlg.ClientSize = new Size(Draw.SI(460), Draw.SI(165));
                dlg.BackColor = pal.WindowBg;
                dlg.ForeColor = pal.TextPrimary;

                Label lbl = new Label { Text = "Select Operating System to inspect (Auto = Live Host Probe):", Left = Draw.SI(16), Top = Draw.SI(16), Width = Draw.SI(428), ForeColor = pal.TextPrimary };
                ComboBox cmb = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Left = Draw.SI(16), Top = Draw.SI(44), Width = Draw.SI(428), BackColor = pal.InputFill, ForeColor = pal.TextPrimary };
                cmb.Items.AddRange(new object[] { "Auto (Current Live OS)", "Windows", "Linux", "macOS", "FreeBSD", "OpenBSD", "NetBSD", "Android", "Haiku", "DOS", "OS/2", "AmigaOS", "WASI", "Generic POSIX" });
                cmb.SelectedIndex = 0;

                FluentButton btnAnalyze = new FluentButton { Text = "Inspect OS Essentials", Kind = ButtonKind.Primary, DialogResult = DialogResult.OK, Left = Draw.SI(196), Top = Draw.SI(106), Width = Draw.SI(150), Height = Draw.SI(34) };
                FluentButton btnCancel = new FluentButton { Text = "Cancel", Kind = ButtonKind.Standard, DialogResult = DialogResult.Cancel, Left = Draw.SI(354), Top = Draw.SI(106), Width = Draw.SI(90), Height = Draw.SI(34) };
                dlg.Controls.AddRange(new Control[] { lbl, cmb, btnAnalyze, btnCancel });
                dlg.AcceptButton = btnAnalyze;
                dlg.CancelButton = btnCancel;
                if (dlg.ShowDialog(this) != DialogResult.OK) return;

                selectedOs = cmb.SelectedIndex == 0 ? "auto" : cmb.SelectedItem.ToString();
            }

            SetDiagBusy(true, "Inspecting OS essentials for " + selectedOs + "...");
            try
            {
                _diagLastEssentials = await Task.Run(() => OsEssentialsAdvisor.AnalyzeOsFamily(selectedOs));
                SetDiagViewMode(DiagViewMode.Essentials);
                _diagStatus.Text = string.Format(CultureInfo.InvariantCulture,
                    "OS Essentials ({0}): {1}/{2} installed ({3}% readiness, {4} critical missing).",
                    _diagLastEssentials.PlatformFamily, _diagLastEssentials.InstalledCount, _diagLastEssentials.TotalEssentials,
                    _diagLastEssentials.ReadinessScore, _diagLastEssentials.MissingCriticalCount);
            }
            catch (Exception ex)
            {
                Logger.LogError("MainForm.RunOsEssentialsAdvisorAsync", ex.Message, ex.StackTrace);
                _diagStatus.Text = "OS Essentials error: " + ex.Message;
            }
            finally
            {
                SetDiagBusy(false);
            }
        }

        void RefreshDiagnosticsFleetList()
        {
            if (_diagRuntimeList == null) return;
            _diagRuntimeList.BeginUpdate();
            _diagRuntimeList.Items.Clear();
            if (_diagLastFleetReport == null || _diagLastFleetReport.Nodes == null || _diagLastFleetReport.Nodes.Count == 0)
            {
                _diagMetricsLbl.Text = T("diagFleetHint", "Use \"Fleet Scan\" to query remote Linux, macOS, Windows, or BSD Optimizer agents via HTTP/HTTPS or SSH.");
                _diagRuntimeList.Items.Add(T("diagNoFleetData", "No remote fleet scan executed yet."));
                _diagCount.Text = "0 nodes";
            }
            else
            {
                _diagMetricsLbl.Text = string.Format(CultureInfo.InvariantCulture,
                    "Fleet: {0}/{1} online  |  Avg Health: {2}/100 (Min: {3})  |  Crit: {4}  |  Warn: {5}  |  {6} ms",
                    _diagLastFleetReport.ReachableCount, _diagLastFleetReport.NodeCount,
                    _diagLastFleetReport.AvgHealthScore, _diagLastFleetReport.MinHealthScore,
                    _diagLastFleetReport.TotalCritical, _diagLastFleetReport.TotalWarning,
                    _diagLastFleetReport.DurationMs);
                foreach (FleetNodeResult n in _diagLastFleetReport.Nodes)
                {
                    string status = n.Reachable
                        ? string.Format(CultureInfo.InvariantCulture, "[OK] Score {0}/100 | Crit: {1} Warn: {2} Fixed: {3} | {4} ms",
                            n.HealthScore, n.CriticalCount, n.WarningCount, n.FixedCount, n.LatencyMs)
                        : ("[OFFLINE] " + (string.IsNullOrEmpty(n.Error) ? "Unreachable" : n.Error));
                    string osInfo = string.IsNullOrEmpty(n.Platform) ? n.Transport.ToUpperInvariant() : (n.Platform + "/" + n.Transport.ToUpperInvariant());
                    _diagRuntimeList.Items.Add(string.Format(CultureInfo.InvariantCulture, "{0} ({1}) — {2}", n.Target, osInfo, status));
                }
                _diagCount.Text = string.Format(CultureInfo.InvariantCulture, "{0} node(s)", _diagLastFleetReport.NodeCount);
            }
            _diagRuntimeList.EndUpdate();
        }

        void ToggleEmbeddedDashboardServer()
        {
            try
            {
                if (_embeddedServer != null && _embeddedServer.IsRunning)
                {
                    _embeddedServer.Stop();
                    _diagWebServerBtn.Text = T("diagStartWebApi", "Start Web API");
                    _diagStatus.Text = T("diagWebApiStopped", "Embedded Web Dashboard & REST API server stopped.");
                    LayoutDiagnosticsTab();
                    return;
                }

                if (_embeddedServer == null) _embeddedServer = new EmbeddedDashboardServer();
                int chosenPort = 8787;
                Exception lastErr = null;
                for (int p = 8787; p <= 8797; p++)
                {
                    try
                    {
                        _embeddedServer.Start("127.0.0.1", p, null, requireAuth: true);
                        chosenPort = p;
                        lastErr = null;
                        break;
                    }
                    catch (Exception ex)
                    {
                        lastErr = ex;
                    }
                }
                if (lastErr != null) throw lastErr;
                _diagWebServerBtn.Text = T("diagStopWebApi", "Stop Web API") + " (:" + chosenPort + ")";
                _diagStatus.Text = string.Format(CultureInfo.InvariantCulture,
                    "Web Dashboard active at {0}  |  192-bit Bearer Token: {1}  |  Prometheus: /api/metrics",
                    _embeddedServer.DashboardUrl, _embeddedServer.ActiveToken);
                LayoutDiagnosticsTab();

                string msg = string.Format(CultureInfo.InvariantCulture,
                    "Embedded Web Dashboard & REST API started!\n\nURL: {0}\nPrometheus Metrics: {0}api/metrics\n192-bit Bearer Token:\n{1}\n\nOpen the dashboard in your browser now? (Token will be copied to clipboard.)",
                    _embeddedServer.DashboardUrl, _embeddedServer.ActiveToken);
                try { Clipboard.SetText(_embeddedServer.ActiveToken); } catch { }
                if (FluentMessageBox.Show(msg, "Optimizer Web Dashboard", MessageBoxButtons.YesNo, MessageBoxIcon.Information) == DialogResult.Yes)
                {
                    Process.Start(_embeddedServer.DashboardUrl);
                }
            }
            catch (Exception ex)
            {
                Logger.LogError("MainForm.ToggleEmbeddedDashboardServer", ex.Message, ex.StackTrace);
                FluentMessageBox.Show("Failed to start embedded Web API server: " + ex.Message, "Optimizer", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        async Task RunFleetOrchestrationDialogAsync()
        {
            if (_diagBusyFlag) return;
            string defaultNodes = (_embeddedServer != null && _embeddedServer.IsRunning)
                ? _embeddedServer.DashboardUrl.TrimEnd('/')
                : "http://127.0.0.1:8787";
            string defaultToken = (_embeddedServer != null && _embeddedServer.IsRunning) ? _embeddedServer.ActiveToken : string.Empty;

            using (Form dlg = new Form())
            {
                dlg.Text = T("diagFleetCap", "Multi-OS Remote Fleet Orchestrator");
                dlg.StartPosition = FormStartPosition.CenterParent;
                dlg.FormBorderStyle = FormBorderStyle.FixedDialog;
                dlg.MaximizeBox = false;
                dlg.MinimizeBox = false;
                dlg.ClientSize = new Size(Draw.SI(520), Draw.SI(265));
                Palette pal = ThemeManager.Current;
                dlg.BackColor = pal.WindowBg;
                dlg.ForeColor = pal.TextPrimary;

                Label lHttp = new Label { Text = "HTTP/HTTPS Agent URLs (comma-separated):", Left = Draw.SI(16), Top = Draw.SI(14), Width = Draw.SI(488), ForeColor = pal.TextPrimary };
                TextBox tbHttp = new TextBox { Text = defaultNodes, Left = Draw.SI(16), Top = Draw.SI(36), Width = Draw.SI(488), BackColor = pal.InputFill, ForeColor = pal.TextPrimary };
                Label lSsh = new Label { Text = "SSH Agent Targets (optional, e.g. ops@10.0.0.2,root@linux-01):", Left = Draw.SI(16), Top = Draw.SI(70), Width = Draw.SI(488), ForeColor = pal.TextPrimary };
                TextBox tbSsh = new TextBox { Left = Draw.SI(16), Top = Draw.SI(92), Width = Draw.SI(488), BackColor = pal.InputFill, ForeColor = pal.TextPrimary };
                Label lTok = new Label { Text = "Bearer Auth Token (optional):", Left = Draw.SI(16), Top = Draw.SI(126), Width = Draw.SI(488), ForeColor = pal.TextPrimary };
                TextBox tbTok = new TextBox { Text = defaultToken, UseSystemPasswordChar = true, Left = Draw.SI(16), Top = Draw.SI(148), Width = Draw.SI(488), BackColor = pal.InputFill, ForeColor = pal.TextPrimary };
                CheckBox chkSimFix = new CheckBox { Text = "Simulate Safe Auto-Fix (--dry-run) across fleet nodes", Left = Draw.SI(16), Top = Draw.SI(184), Width = Draw.SI(488), ForeColor = pal.TextPrimary };
                FluentButton btnDiscover = new FluentButton { Text = "Discover LAN", Kind = ButtonKind.Standard, Left = Draw.SI(16), Top = Draw.SI(218), Width = Draw.SI(120), Height = Draw.SI(32) };
                btnDiscover.Click += async (s, ev) =>
                {
                    btnDiscover.Enabled = false;
                    btnDiscover.Text = "Scanning LAN...";
                    try
                    {
                        List<string> found = await FleetOrchestrator.DiscoverLanAgentsAsync(8787);
                        if (found.Count > 0) tbHttp.Text = string.Join(",", found);
                    }
                    finally
                    {
                        btnDiscover.Text = "Discover LAN";
                        btnDiscover.Enabled = true;
                    }
                };
                FluentButton btnOk = new FluentButton { Text = "Run Fleet Scan", Kind = ButtonKind.Primary, DialogResult = DialogResult.OK, Left = Draw.SI(288), Top = Draw.SI(218), Width = Draw.SI(116), Height = Draw.SI(32) };
                FluentButton btnCancel = new FluentButton { Text = "Cancel", Kind = ButtonKind.Standard, DialogResult = DialogResult.Cancel, Left = Draw.SI(412), Top = Draw.SI(218), Width = Draw.SI(92), Height = Draw.SI(32) };

                dlg.Controls.AddRange(new Control[] { lHttp, tbHttp, lSsh, tbSsh, lTok, tbTok, chkSimFix, btnDiscover, btnOk, btnCancel });
                dlg.AcceptButton = btnOk;
                dlg.CancelButton = btnCancel;
                if (dlg.ShowDialog(this) != DialogResult.OK) return;

                string[] httpNodes = tbHttp.Text.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries);
                string[] sshNodes = tbSsh.Text.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries);
                if (httpNodes.Length == 0 && sshNodes.Length == 0) return;

                SetDiagBusy(true, T("diagFleetRunning", "Orchestrating parallel diagnostics across remote fleet nodes..."));
                _diagCts = new CancellationTokenSource();
                try
                {
                    string action = chkSimFix.Checked ? "autofix" : "scan";
                    _diagLastFleetReport = await FleetOrchestrator.ScanFleetAsync(httpNodes, sshNodes, action, tbTok.Text.Trim(), true, true, _diagCts.Token);
                    SetDiagViewMode(DiagViewMode.Fleet);
                    _diagStatus.Text = string.Format(CultureInfo.InvariantCulture,
                        "Fleet scan completed in {0} ms — {1}/{2} node(s) online, avg score {3}/100.",
                        _diagLastFleetReport.DurationMs, _diagLastFleetReport.ReachableCount, _diagLastFleetReport.NodeCount, _diagLastFleetReport.AvgHealthScore);
                }
                catch (Exception ex)
                {
                    Logger.LogError("MainForm.RunFleetOrchestrationDialogAsync", ex.Message, ex.StackTrace);
                    _diagStatus.Text = "Fleet error: " + ex.Message;
                }
                finally
                {
                    if (_diagCts != null) { _diagCts.Dispose(); _diagCts = null; }
                    SetDiagBusy(false);
                }
            }
        }

        void RefreshDiagnosticsTelemetryList()
        {
            if (_diagRuntimeList == null) return;
            _diagRuntimeList.BeginUpdate();
            _diagRuntimeList.Items.Clear();
            if (_diagLastReport == null || _diagLastReport.ProbeTimings == null || _diagLastReport.ProbeTimings.Count == 0)
            {
                _diagMetricsLbl.Text = string.Format("Platform: {0} ({1})", PlatformManager.Current.Family, PlatformManager.Current.Architecture);
                _diagRuntimeList.Items.Add(T("diagNoTelemetry", "Run a diagnostic scan to view per-probe execution timings."));
                _diagCount.Text = "0 probes";
            }
            else
            {
                _diagMetricsLbl.Text = string.Format("Platform: {0}  |  Workers: {1}  |  Mode: {2}  |  Total: {3} ms",
                    _diagLastReport.PlatformFamily,
                    _diagLastReport.WorkerCount,
                    _diagLastReport.FastMode ? "Fast" : "Full",
                    _diagLastReport.ScanDurationMs);
                foreach (ProbeExecutionSummary p in _diagLastReport.ProbeTimings)
                {
                    string tag = p.Skipped ? "[SKIP]" : (string.IsNullOrEmpty(p.Error) ? "[OK]" : "[ERR]");
                    string detail = p.Skipped ? p.SkipReason : string.Format("{0} ms  |  {1} finding(s)", p.DurationMs, p.FindingsCount);
                    _diagRuntimeList.Items.Add(string.Format("{0} {1} ({2}) — {3}", tag, p.ProbeName, p.ProbeId, detail));
                }
                _diagCount.Text = string.Format("{0} probes", _diagLastReport.ProbeTimings.Count);
            }
            _diagRuntimeList.EndUpdate();
        }

        void UpdateProcessMetricsLabel()
        {
            long memMb;
            uint gdi, user;
            int threads;
            SelfHealingEngine.GetProcessHealthMetrics(out memMb, out gdi, out user, out threads);
            string wd = SelfHealingEngine.WatchdogEnabled ? T("diagOn", "Active") : T("diagOff", "Off");
            _diagMetricsLbl.Text = string.Format("Watchdog: {0}  |  RAM: {1} MB  |  GDI Handles: {2}  |  USER Handles: {3}  |  Threads: {4}",
                wd, memMb, gdi, user, threads);
        }

        void RefreshDiagnosticsRuntimeList()
        {
            if (_diagRuntimeList == null) return;
            List<RuntimeIncident> incidents = SelfHealingEngine.GetIncidentsSnapshot();
            _diagRuntimeList.BeginUpdate();
            _diagRuntimeList.Items.Clear();
            if (incidents.Count == 0)
            {
                _diagRuntimeList.Items.Add(T("diagNoRuntimeIncidents", "No runtime faults recorded. The Self-Healing Engine is actively protecting Optimizer."));
            }
            else
            {
                foreach (RuntimeIncident inc in incidents)
                {
                    string statusTag = inc.AutoHealed ? "[SELF-HEALED]" : "[LOGGED]";
                    string line = string.Format("{0} {1:HH:mm:ss} ({2}x) {3}: {4}{5}",
                        statusTag,
                        inc.LastSeen,
                        inc.OccurrenceCount,
                        inc.Source,
                        inc.Message,
                        string.IsNullOrEmpty(inc.RemediationSummary) ? string.Empty : "  ->  " + inc.RemediationSummary);
                    _diagRuntimeList.Items.Add(line);
                }
            }
            _diagRuntimeList.EndUpdate();
            _diagCount.Text = string.Format(T("diagIncidentCount", "{0} incident(s)"), incidents.Count);
        }

        async Task RunDiagnosticsScanAsync(bool fastMode = false)
        {
            if (_diagBusyFlag)
            {
                if (_diagCts != null) _diagCts.Cancel();
                return;
            }

            SetDiagBusy(true, fastMode ? T("diagFastScanningStart", "Running parallel fast scan...") : T("diagScanningStart", "Initializing 48 parallel diagnostic probes..."));
            if (_diagMode == DiagViewMode.RuntimeLog || _diagMode == DiagViewMode.Telemetry || _diagMode == DiagViewMode.Essentials || _diagMode == DiagViewMode.Fleet) SetDiagViewMode(DiagViewMode.All);

            _diagCts = new CancellationTokenSource();
            var progress = new Progress<DiagnosticProgress>(p =>
            {
                _diagStatus.Text = p.StatusMessage;
            });

            DiagnosticScanOptions opts = new DiagnosticScanOptions { FastMode = fastMode, MaxParallelism = 0, DryRun = false };

            try
            {
                DiagnosticReport previousReport = _diagLastReport;
                DiagnosticReport report = await FaultDetectionEngine.ScanAllAsync(progress, _diagCts.Token, opts);
                _diagLastReport = report;
                _diagAllFindings.Clear();
                _diagAllFindings.AddRange(report.Findings);

                ApplyDiagnosticsFilter();
                UpdateDiagnosticsStats();
                string deltaSuffix = string.Empty;
                if (previousReport != null)
                {
                    DiagnosticReportDiff diff = FaultDetectionEngine.CompareReports(previousReport, report);
                    deltaSuffix = string.Format(CultureInfo.InvariantCulture, " [Δ{0:+#;-#;0} | +{1} new / -{2} resolved]",
                        diff.ScoreDelta, diff.NewFindings.Count, diff.ResolvedFindings.Count);
                }
                _diagStatus.Text = string.Format(
                    T("diagScanComplete", "Scan completed in {0:0.0}s ({4} workers, {5}) — Health Score: {1}/100 ({2} fault(s) found, {3} safe auto-fixable)."),
                    report.ScanDurationMs / 1000.0,
                    report.HealthScore,
                    report.Findings.Count,
                    report.Findings.Count(f => f.IsSafeAutoFix),
                    report.WorkerCount,
                    report.PlatformFamily) + deltaSuffix;
            }
            catch (OperationCanceledException)
            {
                _diagStatus.Text = T("diagScanCancelled", "Diagnostic scan cancelled.");
            }
            catch (Exception ex)
            {
                Logger.LogError("MainForm.RunDiagnosticsScanAsync", ex.Message, ex.StackTrace);
                _diagStatus.Text = "Scan error: " + ex.Message;
            }
            finally
            {
                if (_diagCts != null) { _diagCts.Dispose(); _diagCts = null; }
                SetDiagBusy(false);
            }
        }

        async Task RunDefinitiveFullRepairAsync()
        {
            if (_diagBusyFlag) return;
            string confirmMsg = T("diagConfirmDefinitive",
                "Run Complete Definitive System Repair?\n\nThis will:\n1. Deep-scan all 42 probes (missing files, registry/shell corruption, locks, conflicts, network, disk & services)\n2. Apply ordered atomic repairs with automatic rollback checkpoints\n3. Re-scan to verify every repaired fault is permanently resolved.");
            if (FluentMessageBox.Show(confirmMsg, "Optimizer Definitive Repair", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;

            SetDiagBusy(true, T("diagDefinitiveRunning", "Running closed-loop definitive repair (Scan -> Atomic Fix -> Verification)..."));
            if (_diagMode != DiagViewMode.All) SetDiagViewMode(DiagViewMode.All);
            _diagCts = new CancellationTokenSource();
            var progress = new Progress<DiagnosticProgress>(p => { _diagStatus.Text = p.StatusMessage; });

            try
            {
                DefinitiveRepairResult res = await FaultDetectionEngine.DefinitiveRepairAsync(
                    includeModerate: true,
                    dryRun: false,
                    fastMode: false,
                    progress: progress,
                    cancellationToken: _diagCts.Token);

                _diagLastReport = res.FinalReport;
                _diagAllFindings.Clear();
                if (res.FinalReport != null && res.FinalReport.Findings != null)
                    _diagAllFindings.AddRange(res.FinalReport.Findings);

                ApplyDiagnosticsFilter();
                UpdateDiagnosticsStats();
                if (res.RequiresRestart) ShowRestartNeeded();

                _diagStatus.Text = string.Format(CultureInfo.InvariantCulture,
                    T("diagDefinitiveDone", "Definitive Repair verified in {0:0.0}s: Health {1} -> {2}/100 ({3:+#;-#;0}) | Repaired: {4} | Verified Resolved: {5} | Remaining: {6}."),
                    res.TotalDurationMs / 1000.0,
                    res.BeforeScore,
                    res.AfterScore,
                    res.ScoreDelta,
                    res.RepairedCount,
                    res.VerifiedResolvedCount,
                    res.RemainingFaultCount);
            }
            catch (OperationCanceledException)
            {
                _diagStatus.Text = T("diagScanCancelled", "Diagnostic scan cancelled.");
            }
            catch (Exception ex)
            {
                Logger.LogError("MainForm.RunDefinitiveFullRepairAsync", ex.Message, ex.StackTrace);
                _diagStatus.Text = "Definitive repair error: " + ex.Message;
            }
            finally
            {
                if (_diagCts != null) { _diagCts.Dispose(); _diagCts = null; }
                SetDiagBusy(false);
            }
        }

        async Task RunAutoFixAllSafeAsync(bool dryRun = false)
        {
            if (_diagBusyFlag) return;
            int safeCount = _diagAllFindings.Count(f => f.IsSafeAutoFix);
            if (safeCount == 0) return;

            SetDiagBusy(true, dryRun ? T("diagSimulating", "Simulating auto-repairs (dry-run)...") : T("diagAutoFixing", "Running automatic bug-fixing engine on safe issues..."));
            _diagCts = new CancellationTokenSource();
            var progress = new Progress<DiagnosticProgress>(p => { _diagStatus.Text = p.StatusMessage; });

            try
            {
                int fixedCount = await FaultDetectionEngine.AutoFixAllSafeAsync(_diagAllFindings, progress, _diagCts.Token, dryRun);
                List<ProbeExecutionSummary> prevTimings = _diagLastReport != null ? _diagLastReport.ProbeTimings : new List<ProbeExecutionSummary>();
                int prevWorkers = _diagLastReport != null ? _diagLastReport.WorkerCount : 0;
                bool prevFast = _diagLastReport != null && _diagLastReport.FastMode;

                _diagLastReport = FaultDetectionEngine.BuildReport(_diagAllFindings, _diagLastReport != null ? _diagLastReport.ScanDurationMs : 0);
                _diagLastReport.ProbeTimings = prevTimings;
                _diagLastReport.WorkerCount = prevWorkers;
                _diagLastReport.FastMode = prevFast;
                _diagLastReport.DryRun = dryRun;

                ApplyDiagnosticsFilter();
                UpdateDiagnosticsStats();
                if (!dryRun && _diagAllFindings.Any(f => f.Status == FaultStatus.Fixed && f.RequiresRestart)) ShowRestartNeeded();

                _diagStatus.Text = dryRun
                    ? string.Format(T("diagDryRunDone", "[DRY-RUN] Simulated {0} safe auto-fix(es). No system changes were made."), fixedCount)
                    : string.Format(T("diagAutoFixDone", "Auto-Repair complete: {0} of {1} safe issue(s) fixed. New Health Score: {2}/100."), fixedCount, safeCount, _diagLastReport.HealthScore);
            }
            finally
            {
                if (_diagCts != null) { _diagCts.Dispose(); _diagCts = null; }
                SetDiagBusy(false);
            }
        }

        async Task RunFixSelectedAsync()
        {
            if (_diagBusyFlag) return;
            List<FaultFinding> targets = _diagAllFindings.Where(f => f.Selected && f.CanAutoFix).ToList();
            if (targets.Count == 0) return;

            SetDiagBusy(true, string.Format(T("diagFixingSelected", "Repairing {0} selected issue(s)..."), targets.Count));
            _diagCts = new CancellationTokenSource();

            try
            {
                int ok = 0;
                for (int i = 0; i < targets.Count; i++)
                {
                    if (_diagCts.Token.IsCancellationRequested) break;
                    _diagStatus.Text = string.Format("Fixing ({0}/{1}): {2}", i + 1, targets.Count, targets[i].Title);
                    FixOutcome outcome = await FaultDetectionEngine.FixFindingAsync(targets[i], _diagCts.Token);
                    if (outcome.Succeeded) ok++;
                    if (outcome.RequiresRestart) ShowRestartNeeded();
                    _diagFaultList.Invalidate();
                    UpdateDiagnosticsDetail();
                }

                _diagLastReport = FaultDetectionEngine.BuildReport(_diagAllFindings, _diagLastReport != null ? _diagLastReport.ScanDurationMs : 0);
                ApplyDiagnosticsFilter();
                UpdateDiagnosticsStats();
                _diagStatus.Text = string.Format(T("diagSelectedDone", "Repaired {0} of {1} selected issue(s). Health Score: {2}/100."), ok, targets.Count, _diagLastReport.HealthScore);
            }
            finally
            {
                if (_diagCts != null) { _diagCts.Dispose(); _diagCts = null; }
                SetDiagBusy(false);
            }
        }

        async Task RunFixSingleAsync()
        {
            FaultFinding target = _diagFaultList.SelectedFinding;
            if (_diagBusyFlag || target == null || !target.CanAutoFix) return;

            SetDiagBusy(true, "Fixing: " + target.Title);
            _diagCts = new CancellationTokenSource();
            try
            {
                FixOutcome outcome = await FaultDetectionEngine.FixFindingAsync(target, _diagCts.Token);
                if (outcome.RequiresRestart) ShowRestartNeeded();
                List<ProbeExecutionSummary> prevTimings = _diagLastReport != null ? _diagLastReport.ProbeTimings : new List<ProbeExecutionSummary>();
                int prevWorkers = _diagLastReport != null ? _diagLastReport.WorkerCount : 0;
                bool prevFast = _diagLastReport != null && _diagLastReport.FastMode;
                _diagLastReport = FaultDetectionEngine.BuildReport(_diagAllFindings, _diagLastReport != null ? _diagLastReport.ScanDurationMs : 0);
                _diagLastReport.ProbeTimings = prevTimings;
                _diagLastReport.WorkerCount = prevWorkers;
                _diagLastReport.FastMode = prevFast;
                ApplyDiagnosticsFilter();
                UpdateDiagnosticsStats();
                _diagStatus.Text = outcome.Succeeded
                    ? "Fixed: " + outcome.Summary
                    : "Fix failed: " + outcome.Summary;
            }
            finally
            {
                if (_diagCts != null) { _diagCts.Dispose(); _diagCts = null; }
                SetDiagBusy(false);
            }
        }

        void RunRollbackLastFix()
        {
            if (_diagBusyFlag) return;
            List<RollbackSnapshot> restorable = RollbackManager.GetSnapshots()
                .Where(s => !s.Restored && s.Records != null && s.Records.Count > 0)
                .OrderByDescending(s => s.CreatedAt)
                .ToList();
            if (restorable.Count == 0)
            {
                FluentMessageBox.Show(T("diagNoRollback", "No restorable repair checkpoint is available."), "Optimizer", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            RollbackSnapshot chosen = restorable[0];
            if (restorable.Count > 1)
            {
                using (Form dlg = new Form())
                {
                    Palette pal = ThemeManager.Current;
                    dlg.Text = T("diagRollback", "Rollback Checkpoint History");
                    dlg.StartPosition = FormStartPosition.CenterParent;
                    dlg.FormBorderStyle = FormBorderStyle.FixedDialog;
                    dlg.MaximizeBox = false;
                    dlg.MinimizeBox = false;
                    dlg.ClientSize = new Size(Draw.SI(520), Draw.SI(260));
                    dlg.BackColor = pal.WindowBg;
                    dlg.ForeColor = pal.TextPrimary;

                    Label lbl = new Label { Text = "Select a checkpoint to restore:", Left = Draw.SI(16), Top = Draw.SI(14), Width = Draw.SI(488), ForeColor = pal.TextPrimary };
                    ListBox lb = new ListBox { Left = Draw.SI(16), Top = Draw.SI(38), Width = Draw.SI(488), Height = Draw.SI(164), BackColor = pal.InputFill, ForeColor = pal.TextPrimary };
                    foreach (RollbackSnapshot s in restorable)
                    {
                        lb.Items.Add(string.Format(CultureInfo.InvariantCulture, "{0:yyyy-MM-dd HH:mm:ss}  |  [{1}] {2} ({3} item(s))", s.CreatedAt, s.RuleId, s.Description, s.Records.Count));
                    }
                    lb.SelectedIndex = 0;

                    FluentButton btnOk = new FluentButton { Text = "Restore Selected", Kind = ButtonKind.Primary, DialogResult = DialogResult.OK, Left = Draw.SI(272), Top = Draw.SI(214), Width = Draw.SI(132), Height = Draw.SI(32) };
                    FluentButton btnCancel = new FluentButton { Text = "Cancel", Kind = ButtonKind.Standard, DialogResult = DialogResult.Cancel, Left = Draw.SI(412), Top = Draw.SI(214), Width = Draw.SI(92), Height = Draw.SI(32) };
                    dlg.Controls.AddRange(new Control[] { lbl, lb, btnOk, btnCancel });
                    dlg.AcceptButton = btnOk;
                    dlg.CancelButton = btnCancel;
                    if (dlg.ShowDialog(this) != DialogResult.OK || lb.SelectedIndex < 0) return;
                    chosen = restorable[lb.SelectedIndex];
                }
            }
            else
            {
                string prompt = string.Format(T("diagConfirmRollback", "Restore the last automatic repair checkpoint?\n\n{0} ({1:yyyy-MM-dd HH:mm:ss})"), chosen.Description, chosen.CreatedAt);
                if (FluentMessageBox.Show(prompt, "Optimizer", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
            }

            FixOutcome outcome = RollbackManager.RestoreSnapshot(chosen.Id);
            _diagStatus.Text = outcome.Summary;
            UpdateDiagnosticsButtons();
            FluentMessageBox.Show(outcome.Summary, "Optimizer", MessageBoxButtons.OK, outcome.Succeeded ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        }

        async Task RunOneClickProfileDialogAsync()
        {
            if (_diagBusyFlag) return;
            using (Form dlg = new Form())
            {
                Palette pal = ThemeManager.Current;
                dlg.Text = T("diagProfiles", "1-Click Optimization Profiles");
                dlg.StartPosition = FormStartPosition.CenterParent;
                dlg.FormBorderStyle = FormBorderStyle.FixedDialog;
                dlg.MaximizeBox = false;
                dlg.MinimizeBox = false;
                dlg.ClientSize = new Size(Draw.SI(460), Draw.SI(195));
                dlg.BackColor = pal.WindowBg;
                dlg.ForeColor = pal.TextPrimary;

                Label lbl = new Label { Text = "Select a reversible optimization profile (creates atomic rollback checkpoint):", Left = Draw.SI(16), Top = Draw.SI(14), Width = Draw.SI(428), ForeColor = pal.TextPrimary };
                ComboBox cmb = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Left = Draw.SI(16), Top = Draw.SI(42), Width = Draw.SI(428), BackColor = pal.InputFill, ForeColor = pal.TextPrimary };
                cmb.Items.AddRange(new object[] { "Gaming / Maximum Performance", "Work / Balanced", "Battery Saver", "Maximum Privacy & Security", "Server / Low-Latency" });
                cmb.SelectedIndex = 0;
                CheckBox chkDry = new CheckBox { Text = "Simulate only (--dry-run)", Left = Draw.SI(16), Top = Draw.SI(82), Width = Draw.SI(428), ForeColor = pal.TextPrimary };

                FluentButton btnApply = new FluentButton { Text = "Apply Profile", Kind = ButtonKind.Primary, DialogResult = DialogResult.OK, Left = Draw.SI(216), Top = Draw.SI(136), Width = Draw.SI(130), Height = Draw.SI(34) };
                FluentButton btnCancel = new FluentButton { Text = "Cancel", Kind = ButtonKind.Standard, DialogResult = DialogResult.Cancel, Left = Draw.SI(354), Top = Draw.SI(136), Width = Draw.SI(90), Height = Draw.SI(34) };
                dlg.Controls.AddRange(new Control[] { lbl, cmb, chkDry, btnApply, btnCancel });
                dlg.AcceptButton = btnApply;
                dlg.CancelButton = btnCancel;
                if (dlg.ShowDialog(this) != DialogResult.OK) return;

                SystemProfileKind kind = (SystemProfileKind)cmb.SelectedIndex;
                SetDiagBusy(true, "Applying profile: " + kind + "...");
                try
                {
                    ProfileApplyResult res = await SystemProfilesManager.ApplyProfileAsync(kind, chkDry.Checked);
                    _diagStatus.Text = res.Summary;
                    FluentMessageBox.Show(res.Summary + "\n\n" + string.Join("\n", res.Actions.Select(a => "• " + a)),
                        "Optimizer Profiles", MessageBoxButtons.OK, res.Succeeded ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
                }
                finally
                {
                    SetDiagBusy(false);
                }
            }
        }

        async Task RunDnsBenchmarkDialogAsync()
        {
            if (_diagBusyFlag) return;
            SetDiagBusy(true, "Benchmarking Cloudflare, Google, Quad9, AdGuard & OpenDNS latency...");
            try
            {
                DnsBenchmarkReport bench = await DnsBenchmarkHelper.RunBenchmarkAsync();
                StringBuilder sb = new StringBuilder();
                sb.AppendLine("Real-Time Parallel DNS Benchmark Results:");
                sb.AppendLine();
                foreach (DnsBenchmarkEntry e in bench.Results)
                {
                    sb.AppendFormat(CultureInfo.InvariantCulture, "  • {0} ({1}): {2}\n",
                        e.Provider, e.PrimaryIpv4, e.Reachable ? (e.AvgLatencyMs + " ms avg (min " + e.MinLatencyMs + " ms)") : "UNREACHABLE");
                }
                if (bench.Fastest != null)
                {
                    sb.AppendFormat(CultureInfo.InvariantCulture, "\nFastest: {0} ({1} ms). Apply this DNS with DNS-over-HTTPS (DoH) now?", bench.Fastest.Provider, bench.Fastest.AvgLatencyMs);
                    _diagStatus.Text = string.Format(CultureInfo.InvariantCulture, "DNS Benchmark: Fastest is {0} ({1} ms).", bench.Fastest.Provider, bench.Fastest.AvgLatencyMs);
                    if (FluentMessageBox.Show(sb.ToString(), "Optimizer DNS Benchmark", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes)
                    {
                        FixOutcome o = DnsBenchmarkHelper.ApplyFastestDns(bench.Fastest, enableDoh: true);
                        _diagStatus.Text = o.Summary;
                        FluentMessageBox.Show(o.Summary, "Optimizer DNS Benchmark", MessageBoxButtons.OK, o.Succeeded ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
                    }
                }
                else
                {
                    FluentMessageBox.Show(sb.ToString(), "Optimizer DNS Benchmark", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                }
            }
            finally
            {
                SetDiagBusy(false);
            }
        }

        void RunMaintenanceSchedulerDialog()
        {
            if (_diagBusyFlag) return;
            MaintenanceScheduleStatus st = MaintenanceScheduler.GetStatus();
            string msg = st.Scheduled
                ? (st.Summary + "\n\nDo you want to REMOVE the scheduled weekly auto-repair task?")
                : (st.Summary + "\n\nSchedule automated silent Definitive Auto-Repair every Sunday at 03:00?");
            if (FluentMessageBox.Show(msg, "Optimizer Maintenance Scheduler", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;

            FixOutcome o = st.Scheduled
                ? MaintenanceScheduler.RemoveMaintenanceSchedule()
                : MaintenanceScheduler.ScheduleWeeklyMaintenance("SUN", "03:00");
            _diagStatus.Text = o.Summary;
            FluentMessageBox.Show(o.Summary, "Optimizer Maintenance Scheduler", MessageBoxButtons.OK, o.Succeeded ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        }

        void ExportDiagnosticsReport()
        {
            bool exportEssentials = _diagMode == DiagViewMode.Essentials && _diagLastEssentials != null;
            bool exportFleet = _diagMode == DiagViewMode.Fleet && _diagLastFleetReport != null;
            if (!exportEssentials && !exportFleet && _diagLastReport == null) return;

            using (SaveFileDialog sfd = new SaveFileDialog())
            {
                sfd.Title = T("diagExport", "Export Report");
                sfd.Filter = (exportEssentials || exportFleet)
                    ? "Markdown Report (*.md)|*.md|JSON Report (*.json)|*.json"
                    : "Markdown Report (*.md)|*.md|JSON Report (*.json)|*.json|Prometheus Metrics (*.prom)|*.prom";
                string prefix = exportEssentials ? "Optimizer-OsEssentials-" : (exportFleet ? "Optimizer-FleetReport-" : "Optimizer-DiagnosticReport-");
                sfd.FileName = prefix + DateTime.Now.ToString("yyyyMMdd-HHmm", CultureInfo.InvariantCulture) + ".md";
                if (sfd.ShowDialog() != DialogResult.OK) return;

                try
                {
                    if (exportEssentials)
                    {
                        string data = sfd.FileName.EndsWith(".json", StringComparison.OrdinalIgnoreCase)
                            ? OsEssentialsAdvisor.FormatJson(_diagLastEssentials)
                            : OsEssentialsAdvisor.FormatMarkdown(_diagLastEssentials);
                        RollbackManager.WriteFileAtomically(sfd.FileName, new System.Text.UTF8Encoding(false).GetBytes(data));
                    }
                    else if (exportFleet)
                    {
                        string data = sfd.FileName.EndsWith(".json", StringComparison.OrdinalIgnoreCase)
                            ? FleetOrchestrator.FormatJson(_diagLastFleetReport)
                            : FleetOrchestrator.FormatMarkdown(_diagLastFleetReport);
                        RollbackManager.WriteFileAtomically(sfd.FileName, new System.Text.UTF8Encoding(false).GetBytes(data));
                    }
                    else
                    {
                        FaultDetectionEngine.ExportReport(_diagLastReport, sfd.FileName);
                    }
                    _diagStatus.Text = string.Format(T("diagExported", "Diagnostic report exported to {0}"), Path.GetFileName(sfd.FileName));
                }
                catch (Exception ex)
                {
                    Logger.LogError("MainForm.ExportDiagnosticsReport", ex.Message, ex.StackTrace);
                    FluentMessageBox.Show(ex.Message, "Optimizer", MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
            }
        }

        void SetDiagBusy(bool busy, string status = null)
        {
            _diagBusyFlag = busy;
            _diagBusy.Running = busy;
            if (status != null) _diagStatus.Text = status;
            _diagScanBtn.Text = busy ? T("diagCancel", "Cancel") : T("diagScanNow", "Scan System");
            UpdateDiagnosticsButtons();
            LayoutDiagnosticsTab();
        }

        void ApplyDiagnosticsFilter()
        {
            string keepId = _diagFaultList.SelectedFinding != null ? _diagFaultList.SelectedFinding.Id : null;
            string q = (_diagSearch.Text ?? string.Empty).Trim();

            IEnumerable<FaultFinding> seq = _diagAllFindings;
            switch (_diagMode)
            {
                case DiagViewMode.Critical:
                    seq = seq.Where(f => f.Severity == FaultSeverity.Critical && f.Status != FaultStatus.Fixed);
                    break;
                case DiagViewMode.AutoFixable:
                    seq = seq.Where(f => f.IsSafeAutoFix);
                    break;
                case DiagViewMode.Fixed:
                    seq = seq.Where(f => f.Status == FaultStatus.Fixed);
                    break;
            }

            if (q.Length > 0)
            {
                seq = seq.Where(f =>
                    (f.Title != null && f.Title.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0) ||
                    (f.RootCause != null && f.RootCause.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0) ||
                    (f.RuleId != null && f.RuleId.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0) ||
                    (f.Evidence != null && f.Evidence.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0));
            }

            List<FaultFinding> filtered = seq.ToList();
            _diagFaultList.EmptyText = _diagLastReport == null
                ? T("diagEmptyBeforeScan", "Click \"Scan System\" to run 48 parallel capability-gated probes across your OS and Optimizer.")
                : T("diagEmptyHealthy", "No faults match this filter. Your system looks healthy!");
            _diagFaultList.SetItems(filtered, keepId);
            _diagCount.Text = string.Format(T("diagShowingCount", "{0} of {1} finding(s)"), filtered.Count, _diagAllFindings.Count);
            UpdateDiagnosticsButtons();
            UpdateDiagnosticsDetail();
        }

        void UpdateDiagnosticsStats()
        {
            int score = _diagLastReport != null ? FaultDetectionEngine.CalculateHealthScore(_diagAllFindings) : -1;
            int active = _diagAllFindings.Count(f => f.Status != FaultStatus.Fixed && f.Status != FaultStatus.Ignored);
            int fixedCount = _diagAllFindings.Count(f => f.Status == FaultStatus.Fixed);

            _diagScoreTile.Value = score < 0 ? "—" : (score.ToString(CultureInfo.InvariantCulture) + "/100");
            _diagScoreTile.ValueTone = score < 0 ? LabelTone.Accent : (score >= 85 ? LabelTone.Success : (score >= 60 ? LabelTone.Accent : LabelTone.Danger));
            _diagFoundTile.Value = active.ToString(CultureInfo.InvariantCulture);
            _diagFoundTile.ValueTone = active == 0 ? LabelTone.Success : (_diagAllFindings.Any(f => f.Severity == FaultSeverity.Critical && f.Status != FaultStatus.Fixed) ? LabelTone.Danger : LabelTone.Primary);
            _diagFixedTile.Value = fixedCount.ToString(CultureInfo.InvariantCulture);
            _diagSelfHealTile.Value = SelfHealingEngine.TotalAutoHeals.ToString(CultureInfo.InvariantCulture);
        }

        void UpdateDiagnosticsButtons()
        {
            bool idle = !_diagBusyFlag;
            bool hasSafe = _diagAllFindings.Any(f => f.IsSafeAutoFix);
            _diagFastScanBtn.Enabled = idle;
            _diagAutoFixBtn.Enabled = idle && hasSafe;
            _diagDefinitiveRepairBtn.Enabled = idle;
            _diagDryRunBtn.Enabled = idle && hasSafe;
            _diagFixSelectedBtn.Enabled = idle && _diagAllFindings.Any(f => f.Selected && f.CanAutoFix);
            _diagExportBtn.Enabled = idle && (_diagLastReport != null || _diagLastEssentials != null || _diagLastFleetReport != null);
            _diagFleetScanBtn.Enabled = idle;
            _diagEssentialsBtn.Enabled = idle;
            _diagProfilesBtn.Enabled = idle;
            _diagDnsBenchBtn.Enabled = idle;
            _diagScheduleBtn.Enabled = idle;
            _diagRollbackBtn.Enabled = idle && RollbackManager.GetLatestRestorableSnapshot() != null;
            FaultFinding sel = _diagFaultList != null ? _diagFaultList.SelectedFinding : null;
            _diagFixSingleBtn.Enabled = idle && sel != null && sel.CanAutoFix;
        }

        void UpdateDiagnosticsDetail()
        {
            if (_diagDetailBody == null) return;
            FaultFinding f = _diagFaultList.SelectedFinding;
            if (f == null)
            {
                _diagDetailBody.Text = T("diagSelectPrompt", "Select a detected fault above to inspect its root cause, technical evidence, and automated remediation plan.");
                _diagFixSingleBtn.Enabled = false;
                LayoutDiagnosticsTab();
                return;
            }

            List<string> lines = new List<string>
            {
                f.Title + "  [" + f.RuleId + "]",
                T("diagLblDescription", "Description: ") + f.Description,
                T("diagLblRootCause", "Root Cause: ") + f.RootCause
            };
            if (!string.IsNullOrWhiteSpace(f.Evidence))
                lines.Add(T("diagLblEvidence", "Evidence: ") + f.Evidence);
            lines.Add(T("diagLblRemediation", "Automated Fix: ") + f.RecommendedAction);
            if (!string.IsNullOrWhiteSpace(f.FixResultMessage))
                lines.Add(T("diagLblOutcome", "Outcome: ") + f.FixResultMessage + (string.IsNullOrEmpty(f.RollbackId) ? string.Empty : "  (Checkpoint: " + f.RollbackId + ")"));

            _diagDetailBody.Text = string.Join(Environment.NewLine, lines);
            _diagFixSingleBtn.Enabled = !_diagBusyFlag && f.CanAutoFix;
            LayoutDiagnosticsTab();
        }

        void LayoutDiagnosticsTab()
        {
            if (_diagLayingOut || _diagDetailCard == null) return;
            Size area = diagnosticsTab.ClientSize;
            if (area.Width <= 0 || area.Height <= 0) return;
            _diagLayingOut = true;
            diagnosticsTab.SuspendLayout();
            try
            {
                int margin = Draw.SI(16), gap = Draw.SI(12);
                int innerW = Math.Max(Draw.SI(320), area.Width - margin * 2);
                int y = margin + diagnosticsTab.AutoScrollPosition.Y;

                // 4 StatTiles across
                int tileGap = Draw.SI(10);
                int cols = innerW >= Draw.SI(680) ? 4 : 2;
                int tileW = (innerW - tileGap * (cols - 1)) / cols;
                int tileH = Draw.SI(72);
                StatTile[] tiles = { _diagScoreTile, _diagFoundTile, _diagFixedTile, _diagSelfHealTile };
                for (int i = 0; i < tiles.Length; i++)
                {
                    int col = i % cols, row = i / cols;
                    Place(tiles[i], margin + col * (tileW + tileGap), y + row * (tileH + tileGap), tileW, tileH);
                }
                int tileRows = (tiles.Length + cols - 1) / cols;
                y += tileRows * tileH + (tileRows - 1) * tileGap + gap;

                // Action card
                int h1 = LayoutDiagActionCard(innerW);
                Place(_diagActionCard, margin, y, innerW, h1);
                y += h1 + gap;

                // Detail card height calculation so list card fills remaining viewport comfortably
                int detailH = LayoutDiagDetailCard(innerW);
                int remaining = area.Height - (y - diagnosticsTab.AutoScrollPosition.Y) - detailH - gap - margin;
                int listCardH = Math.Max(Draw.SI(260), remaining);

                LayoutDiagListCard(innerW, listCardH);
                Place(_diagListCard, margin, y, innerW, listCardH);
                y += listCardH + gap;

                Place(_diagDetailCard, margin, y, innerW, detailH);
                y += detailH;

                Size min = new Size(0, y - diagnosticsTab.AutoScrollPosition.Y + margin);
                if (diagnosticsTab.AutoScrollMinSize != min) diagnosticsTab.AutoScrollMinSize = min;
            }
            finally
            {
                diagnosticsTab.ResumeLayout(false);
                _diagLayingOut = false;
            }
        }

        int LayoutDiagActionCard(int w)
        {
            int pad = Draw.SI(16), inner = w - pad * 2, y = pad;
            Place(_diagActionCap, pad, y, inner, Draw.SI(24));
            y += Draw.SI(26);

            int sh = WrapHeight(_diagStatus, _diagStatus.Text, inner);
            Place(_diagStatus, pad, y, inner, Math.Max(Draw.SI(20), sh));
            y += Math.Max(Draw.SI(20), sh) + Draw.SI(10);

            int bh = Draw.SI(34), bgap = Draw.SI(8);
            FluentButton[] buttons = { _diagScanBtn, _diagFastScanBtn, _diagAutoFixBtn, _diagDefinitiveRepairBtn, _diagDryRunBtn, _diagFixSelectedBtn, _diagRollbackBtn, _diagExportBtn, _diagWebServerBtn, _diagFleetScanBtn, _diagEssentialsBtn, _diagProfilesBtn, _diagDnsBenchBtn, _diagScheduleBtn };
            int bx = pad;
            foreach (FluentButton b in buttons)
            {
                int bw = ButtonWidth(b, Draw.SI(116));
                if (bx > pad && bx + bw > w - pad)
                {
                    bx = pad;
                    y += bh + bgap;
                }
                Place(b, bx, y, bw, bh);
                bx += bw + bgap;
            }
            y += bh + Draw.SI(8);

            Place(_diagBusy, pad, y, inner, Draw.SI(5));
            return y + Draw.SI(14);
        }

        void LayoutDiagListCard(int w, int h)
        {
            int pad = Draw.SI(16), inner = w - pad * 2, y = pad;

            int countW = Draw.SI(140);
            Place(_diagListCap, pad, y, Math.Max(Draw.SI(120), inner - countW - Draw.SI(8)), Draw.SI(24));
            Place(_diagCount, w - pad - countW, y + Draw.SI(2), countW, Draw.SI(20));
            y += Draw.SI(28);

            // Filter links row
            LinkLabel[] filters = { _diagFilterAll, _diagFilterCrit, _diagFilterAuto, _diagFilterFixed, _diagFilterTelemetry, _diagFilterEssentials, _diagFilterFleet, _diagFilterRuntime };
            int fx = pad;
            int linkH = Draw.SI(22);
            foreach (LinkLabel l in filters)
            {
                Size ps = l.PreferredSize;
                Place(l, fx, y, ps.Width, linkH);
                fx += ps.Width + Draw.SI(14);
            }
            if (_diagToggleSelect.Visible)
            {
                Size ts = _diagToggleSelect.PreferredSize;
                Place(_diagToggleSelect, Math.Max(fx + Draw.SI(8), w - pad - ts.Width), y, ts.Width, linkH);
            }
            y += linkH + Draw.SI(8);

            if (_diagMode == DiagViewMode.RuntimeLog || _diagMode == DiagViewMode.Telemetry || _diagMode == DiagViewMode.Essentials || _diagMode == DiagViewMode.Fleet)
            {
                int clearW = _diagClearRuntimeBtn.Visible ? ButtonWidth(_diagClearRuntimeBtn, Draw.SI(110)) : 0;
                int clearH = Draw.SI(30);
                Place(_diagMetricsLbl, pad, y + Draw.SI(4), Math.Max(Draw.SI(100), inner - (clearW > 0 ? clearW + Draw.SI(12) : 0)), Draw.SI(22));
                if (_diagClearRuntimeBtn.Visible) Place(_diagClearRuntimeBtn, w - pad - clearW, y, clearW, clearH);
                y += clearH + Draw.SI(8);

                Place(_diagRuntimeList, pad, y, inner, Math.Max(Draw.SI(100), h - y - pad));
            }
            else
            {
                int searchH = Draw.SI(30);
                Place(_diagSearch, pad, y, inner, searchH);
                y += searchH + Draw.SI(8);

                Place(_diagFaultList, pad, y, inner, Math.Max(Draw.SI(100), h - y - pad));
            }
        }

        int LayoutDiagDetailCard(int w)
        {
            int pad = Draw.SI(16), inner = w - pad * 2, y = pad;
            int bw = ButtonWidth(_diagFixSingleBtn, Draw.SI(130)), bh = Draw.SI(32);

            Place(_diagDetailCap, pad, y, Math.Max(Draw.SI(120), inner - bw - Draw.SI(12)), Draw.SI(24));
            Place(_diagFixSingleBtn, w - pad - bw, y - Draw.SI(2), bw, bh);
            y += Math.Max(Draw.SI(26), bh + Draw.SI(4));

            int bodyH = WrapHeight(_diagDetailBody, _diagDetailBody.Text, inner);
            Place(_diagDetailBody, pad, y, inner, Math.Max(Draw.SI(36), bodyH + Draw.SI(4)));
            return y + Math.Max(Draw.SI(36), bodyH + Draw.SI(4)) + pad;
        }
    }
}
