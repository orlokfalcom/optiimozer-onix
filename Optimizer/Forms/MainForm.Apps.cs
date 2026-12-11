using System;
using System.Collections.Generic;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace Optimizer {
    public sealed partial class MainForm {
        ScrollHost _appsHost;
        CardPanel _appsBar;
        CardPanel[] _appsCats;
        Panel[] _appsGroups;
        FluentLabel[] _appsCatCaps, _appsCatCounts;
        LinkLabel[] _appsCatToggles;
        TextBox _appsSearch;
        FluentLabel _appsSelected, _appsNoMatch, _appsError;
        FluentButton _appsAutoDetectBtn, _appsUpdatesBtn;
        LinkLabel _appsClear, _appsOnlyNeeded;
        HashSet<string> _appsAutoDetectedTags = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        bool _appsFilterNeededOnly, _appsAutoDetecting;
        int _appsTileW;
        bool _appsLayingOut, _appsBulk;

        bool UpdateGoToDownloadsButtonState()
        {
            string folder = txtDownloadFolder.Text;
            bool available = !string.IsNullOrWhiteSpace(folder) && Directory.Exists(folder);
            goToDownloadsB.Enabled = available;
            return available;
        }

        void InitAppsUi()
        {
            appsTab.SuspendLayout();
            appsTab.AutoScroll = true;

            _appsHost = new ScrollHost();
            appsTab.Controls.Add(_appsHost);

            _appsCats = new[] { cardSystemTools, cardInternet, cardCoding, cardSoundVideo };
            _appsGroups = new[] { groupSystemTools, groupInternet, groupCoding, groupSoundVideo };
            Label[] sources = { lblSystemTools, lblInternet, lblCoding, lblVideoSound };
            _appsCatCaps = new FluentLabel[4];
            _appsCatCounts = new FluentLabel[4];
            _appsCatToggles = new LinkLabel[4];

            for (int i = 0; i < 4; i++)
            {
                int index = i;
                CardPanel card = _appsCats[i];
                Reparent(card, _appsHost);
                card.Padding = Padding.Empty;
                card.Margin = Padding.Empty;

                Panel group = _appsGroups[i];
                group.AutoScroll = false;
                group.Dock = DockStyle.None;
                group.Anchor = AnchorStyles.Top | AnchorStyles.Left;

                _appsCatCaps[i] = Mirror(sources[i], card, 11f, Typography.Weight.Semibold, LabelTone.Primary, LayoutAppsTab);
                _appsCatCounts[i] = NewLabel(card, 9f, Typography.Weight.Regular, LabelTone.Secondary);
                _appsCatToggles[i] = NewLink(card);
                _appsCatToggles[i].LinkClicked += (s, e) => ToggleAppsCategory(index);
                sources[i].Visible = false;
            }

            Reparent(appsTitle, appsTab);
            Reparent(btnGetFeed, appsTab);

            _appsAutoDetectBtn = new FluentButton
            {
                Kind = ButtonKind.Primary,
                Font = Typography.Get(9.5f, Typography.Weight.Regular),
                Text = T("appsAutoDetect", "Auto-Detect Needed")
            };
            _appsAutoDetectBtn.Click += async (s, e) => await RunAppsAutoDetectAsync();
            appsTab.Controls.Add(_appsAutoDetectBtn);

            _appsUpdatesBtn = new FluentButton
            {
                Kind = ButtonKind.Standard,
                Font = Typography.Get(9.5f, Typography.Weight.Regular),
                Text = T("appsCheckUpdates", "Check Updates")
            };
            _appsUpdatesBtn.Click += async (s, e) => await RunCheckInstalledUpdatesAsync();
            appsTab.Controls.Add(_appsUpdatesBtn);

            _appsSearch = new TextBox { Font = Typography.Get(10f, Typography.Weight.Regular) };
            appsTab.Controls.Add(_appsSearch);
            _appsSelected = NewLabel(appsTab, 9.5f, Typography.Weight.Semibold, LabelTone.Secondary);
            _appsOnlyNeeded = NewLink(appsTab);
            _appsOnlyNeeded.Visible = false;
            _appsOnlyNeeded.LinkClicked += (s, e) =>
            {
                _appsFilterNeededOnly = !_appsFilterNeededOnly;
                ApplyAppsFilter();
            };
            _appsClear = NewLink(appsTab);
            _appsClear.LinkClicked += (s, e) =>
            {
                _appsFilterNeededOnly = false;
                SetAppsChecked(AllAppTiles(), false);
                ApplyAppsFilter();
            };

            _appsNoMatch = NewLabel(_appsHost, 10f, Typography.Weight.Regular, LabelTone.Secondary);
            _appsNoMatch.TextAlign = ContentAlignment.MiddleCenter;
            _appsNoMatch.Visible = false;

            // the designer label stays hidden in a collapsed panel; this card-styled copy is shown instead
            _appsError = Mirror(txtFeedError, _appsHost, 11f, Typography.Weight.Semibold, LabelTone.Secondary, LayoutAppsTab);
            _appsError.TextAlign = ContentAlignment.MiddleCenter;
            _appsError.Visible = false;
            Reparent(txtFeedError, panel10);

            _appsBar = NewCard(appsTab);
            foreach (Control c in panelCommonApps.Controls.Cast<Control>().ToArray()) Reparent(c, _appsBar);
            txtDownloadFolder.TextChanged += (s, e) => UpdateGoToDownloadsButtonState();
            btnDownloadApps.Kind = ButtonKind.Primary;
            foreach (Label l in new[] { setDownDirLbl, bitPref })
            {
                l.AutoSize = true;
                l.Font = Typography.Get(9.5f, Typography.Weight.Semibold);
            }
            txtDownloadStatus.AutoSize = false;
            txtDownloadStatus.AutoEllipsis = true;
            txtDownloadStatus.Font = Typography.Get(9.5f, Typography.Weight.Regular);
            linkWarnings.AutoSize = true;
            linkWarnings.Font = Typography.Get(9.5f, Typography.Weight.Regular);
            txtDownloadFolder.Font = Typography.Get(10f, Typography.Weight.Regular);

            tableApps.Visible = false;
            panel10.Visible = false;
            panelCommonApps.Visible = false;

            _appsSearch.TextChanged += (s, e) => ApplyAppsFilter();
            _appsSearch.KeyDown += (s, e) =>
            {
                if (e.KeyCode == Keys.Escape) { _appsSearch.Clear(); e.SuppressKeyPress = true; }
            };
            linkWarnings.VisibleChanged += (s, e) => LayoutAppsTab();

            appsTab.ResumeLayout(false);
            appsTab.Layout += (s, e) => LayoutAppsTab();
            _appsHost.Resize += (s, e) => LayoutAppsCards();
        }

        void RefreshAppsStrings()
        {
            if (_appsHost == null) return;
            SetCue(_appsSearch, T("appsSearch", "Search apps"));
            if (_appsAutoDetectBtn != null)
            {
                _appsAutoDetectBtn.Text = _appsAutoDetecting
                    ? T("appsAutoDetecting", "Detecting...")
                    : T("appsAutoDetect", "Auto-Detect Needed");
            }
            if (_appsUpdatesBtn != null) _appsUpdatesBtn.Text = T("appsCheckUpdates", "Check Updates");
            _appsClear.Text = T("appsClearSelection", "Clear selection");
            _appsNoMatch.Text = T("appsNoMatch", "No apps match your search.");
            if (_modernTips != null)
            {
                _modernTips.SetToolTip(changeDownDirB, T("appsBrowseFolder", "Choose the download folder"));
                _modernTips.SetToolTip(btnGetFeed, T("appsRefreshTip", "Download the latest app list"));
                if (_appsAutoDetectBtn != null) _modernTips.SetToolTip(_appsAutoDetectBtn, T("appsAutoDetectTip", "Automatically inspect the OS and select every missing runtime & app needed for full performance"));
            }
            UpdateAppsSelection();
        }

        IEnumerable<AppCard> AppTiles(int category)
        {
            return _appsGroups[category].Controls.OfType<AppCard>();
        }

        IEnumerable<AppCard> AllAppTiles()
        {
            return Enumerable.Range(0, 4).SelectMany(AppTiles);
        }

        void SetAppsSelectionEnabled(bool enabled)
        {
            if (_appsGroups == null) return;

            foreach (AppCard card in AllAppTiles()) card.Enabled = enabled;
            if (_appsClear != null) _appsClear.Enabled = enabled;
            if (_appsAutoDetectBtn != null) _appsAutoDetectBtn.Enabled = enabled;
            if (_appsUpdatesBtn != null) _appsUpdatesBtn.Enabled = enabled;
            if (_appsOnlyNeeded != null) _appsOnlyNeeded.Enabled = enabled;

            if (_appsCatToggles != null)
            {
                foreach (LinkLabel toggle in _appsCatToggles) toggle.Enabled = enabled;
            }
        }

        bool AppMatches(AppCard card)
        {
            if (_appsFilterNeededOnly && _appsAutoDetectedTags.Count > 0)
            {
                if (string.IsNullOrEmpty(card.appTitle.Name) || !_appsAutoDetectedTags.Contains(card.appTitle.Name))
                    return false;
            }
            string q = _appsSearch == null ? string.Empty : _appsSearch.Text.Trim();
            return q.Length == 0 || card.appTitle.Text.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0;
        }

        async Task RunAppsAutoDetectAsync()
        {
            if (_appsAutoDetecting) return;
            _appsAutoDetecting = true;
            if (_appsAutoDetectBtn != null)
            {
                _appsAutoDetectBtn.Enabled = false;
                _appsAutoDetectBtn.Text = T("appsAutoDetecting", "Detecting...");
            }
            txtDownloadStatus.Text = T("appsAutoDetectRunning", "Scanning OS, DLLs, runtimes & installed software to find everything your system needs...");
            LayoutAppsTab();

            try
            {
                // Sync 64/32-bit installer preference automatically with actual OS architecture
                if (Environment.Is64BitOperatingSystem) c64.Checked = true;
                else c32.Checked = true;

                List<string> availableTags = AllAppTiles()
                    .Select(c => c.appTitle.Name)
                    .Where(n => !string.IsNullOrWhiteSpace(n))
                    .ToList();

                AutoDetectAppsResult res = await Task.Run(() => OsEssentialsAdvisor.AutoDetectNeededApps(availableTags));

                _appsAutoDetectedTags = new HashSet<string>(res.RecommendedFeedTags, StringComparer.OrdinalIgnoreCase);
                Dictionary<string, NeededAppRecommendation> byTag = res.Recommendations
                    .Where(r => !string.IsNullOrEmpty(r.FeedTag))
                    .GroupBy(r => r.FeedTag, StringComparer.OrdinalIgnoreCase)
                    .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

                List<AppCard> toCheck = new List<AppCard>();
                foreach (AppCard card in AllAppTiles())
                {
                    if (!string.IsNullOrEmpty(card.appTitle.Name) && _appsAutoDetectedTags.Contains(card.appTitle.Name))
                    {
                        toCheck.Add(card);
                        if (_modernTips != null && byTag.TryGetValue(card.appTitle.Name, out NeededAppRecommendation rec))
                        {
                            _modernTips.SetToolTip(card, "[" + rec.Priority + "] " + rec.Reason);
                            _modernTips.SetToolTip(card.appTitle, "[" + rec.Priority + "] " + rec.Reason);
                        }
                    }
                }

                SetAppsChecked(AllAppTiles(), false);
                if (toCheck.Count > 0)
                {
                    SetAppsChecked(toCheck, true);
                    _appsFilterNeededOnly = true;
                    cAutoInstall.Checked = true;
                }
                else
                {
                    _appsFilterNeededOnly = false;
                }

                ApplyAppsFilter();

                txtDownloadStatus.Text = string.Format(CultureInfo.InvariantCulture,
                    T("appsAutoDetectDone", "Auto-Detect ({0}): {1} catalog app(s) auto-selected + {2} OS runtime(s) missing ({3}/{4} already installed)."),
                    res.PlatformFamily, res.NeededFeedCount, res.MissingSystemRuntimeCount, res.AlreadyInstalledCount, res.TotalChecked);

                if (res.NeededFeedCount == 0 && res.MissingSystemRuntimeCount == 0)
                {
                    FluentMessageBox.Show(
                        T("appsAutoDetectAllGood", "Your system already has all essential runtimes, codecs, archivers, and core apps installed!"),
                        "Optimizer Auto-Detect", MessageBoxButtons.OK, MessageBoxIcon.Information);
                }
                else
                {
                    StringBuilder msg = new StringBuilder();
                    msg.AppendFormat(CultureInfo.InvariantCulture, "Detected OS: {0} ({1})\n\n", res.PlatformFamily, res.Is64BitOs ? "64-bit" : "32-bit");
                    if (res.NeededFeedCount > 0)
                    {
                        msg.AppendFormat(CultureInfo.InvariantCulture, "Auto-selected {0} missing catalog app(s) (ready to click Download):\n", res.NeededFeedCount);
                        foreach (NeededAppRecommendation r in res.Recommendations.Where(x => !x.Installed && _appsAutoDetectedTags.Contains(x.FeedTag)))
                        {
                            msg.AppendFormat(CultureInfo.InvariantCulture, "  • [{0}] {1} — {2}\n", r.Priority, r.Name, r.Reason);
                        }
                        msg.AppendLine();
                    }

                    List<OsEssentialApp> installableSys = res.MissingSystemEssentials
                        .Where(a => !string.IsNullOrWhiteSpace(a.InstallCommand) && !a.InstallCommand.StartsWith("Manual", StringComparison.OrdinalIgnoreCase))
                        .ToList();

                    if (installableSys.Count > 0)
                    {
                        msg.AppendFormat(CultureInfo.InvariantCulture, "Also detected {0} missing OS-level runtime(s)/tool(s) via {1}:\n", installableSys.Count, res.PackageManager);
                        foreach (OsEssentialApp a in installableSys)
                        {
                            msg.AppendFormat(CultureInfo.InvariantCulture, "  • [{0}] {1}\n", a.Priority, a.Name);
                        }
                        msg.Append("\nInstall these missing OS runtimes automatically via " + res.PackageManager + " now?");

                        if (FluentMessageBox.Show(msg.ToString(), "Optimizer Auto-Detect", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes)
                        {
                            int okCnt = 0;
                            foreach (OsEssentialApp app in installableSys)
                            {
                                txtDownloadStatus.Text = "Installing " + app.Name + " via " + app.PackageManager + "...";
                                FixOutcome o = await OsEssentialsAdvisor.InstallEssentialAsync(app, false);
                                if (o.Succeeded) okCnt++;
                            }
                            txtDownloadStatus.Text = string.Format(CultureInfo.InvariantCulture,
                                "Installed {0}/{1} OS runtime(s) via {2}. Click Download to install the {3} selected catalog app(s).",
                                okCnt, installableSys.Count, res.PackageManager, res.NeededFeedCount);
                        }
                    }
                    else
                    {
                        FluentMessageBox.Show(msg.ToString(), "Optimizer Auto-Detect", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    }
                }
            }
            catch (Exception ex)
            {
                Logger.LogError("MainForm.RunAppsAutoDetectAsync", ex.Message, ex.StackTrace);
                txtDownloadStatus.Text = "Auto-Detect error: " + ex.Message;
            }
            finally
            {
                _appsAutoDetecting = false;
                if (_appsAutoDetectBtn != null)
                {
                    _appsAutoDetectBtn.Enabled = true;
                    _appsAutoDetectBtn.Text = T("appsAutoDetect", "Auto-Detect Needed");
                }
                LayoutAppsTab();
            }
        }

        async Task RunCheckInstalledUpdatesAsync()
        {
            if (_appsAutoDetecting) return;
            _appsAutoDetecting = true;
            if (_appsUpdatesBtn != null) _appsUpdatesBtn.Enabled = false;
            txtDownloadStatus.Text = T("appsCheckingUpdates", "Checking all installed applications for updates via winget...");
            try
            {
                AppUpdatesReport rep = await OsEssentialsAdvisor.CheckInstalledAppUpdatesAsync();
                txtDownloadStatus.Text = rep.Summary;
                if (rep.AvailableUpdatesCount == 0)
                {
                    FluentMessageBox.Show(rep.Summary, "Optimizer App Updates", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return;
                }

                StringBuilder sb = new StringBuilder();
                sb.AppendLine(rep.Summary);
                sb.AppendLine();
                foreach (InstalledAppUpdate u in rep.Updates.Take(15))
                {
                    sb.AppendFormat(CultureInfo.InvariantCulture, "  • {0} ({1} -> {2})\n", u.Name, u.CurrentVersion, u.AvailableVersion);
                }
                if (rep.Updates.Count > 15) sb.AppendFormat(CultureInfo.InvariantCulture, "  ...and {0} more.\n", rep.Updates.Count - 15);
                sb.Append("\nUpgrade all outdated apps automatically via winget now?");

                if (FluentMessageBox.Show(sb.ToString(), "Optimizer App Updates", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes)
                {
                    txtDownloadStatus.Text = "Upgrading installed apps via winget...";
                    FixOutcome o = await OsEssentialsAdvisor.UpgradeAllAppsAsync();
                    txtDownloadStatus.Text = o.Summary;
                    FluentMessageBox.Show(o.Summary, "Optimizer App Updates", MessageBoxButtons.OK, o.Succeeded ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
                }
            }
            catch (Exception ex)
            {
                txtDownloadStatus.Text = "Update check error: " + ex.Message;
            }
            finally
            {
                _appsAutoDetecting = false;
                if (_appsUpdatesBtn != null) _appsUpdatesBtn.Enabled = true;
            }
        }

        void OnAppsFeedPopulated()
        {
            if (_appsHost == null) return;

            int widest = 0;
            foreach (AppCard card in AllAppTiles())
            {
                card.StretchToHost = false;
                card.AutoSize = false;
                card.appTitle.AutoSize = false;
                card.Cursor = Cursors.Hand;
                card.appTitle.CheckedChanged += (s, e) => { if (!_appsBulk) UpdateAppsSelection(); };
                widest = Math.Max(widest, card.appTitle.GetPreferredSize(Size.Empty).Width);
            }
            // icon + gaps + the check glyph's own preferred width
            _appsTileW = Math.Max(Draw.SI(170), Math.Min(Draw.SI(300), widest + Draw.SI(56)));

            ApplyAppsFilter();
        }

        void ApplyAppsFilter()
        {
            if (_appsHost == null) return;
            foreach (AppCard card in AllAppTiles()) card.Visible = AppMatches(card);
            UpdateAppsSelection();
        }

        void SetAppsChecked(IEnumerable<AppCard> cards, bool value)
        {
            _appsBulk = true;
            try
            {
                foreach (AppCard card in cards.ToArray()) card.appTitle.Checked = value;
            }
            finally
            {
                _appsBulk = false;
            }
            UpdateAppsSelection();
        }

        void ToggleAppsCategory(int category)
        {
            AppCard[] shown = AppTiles(category).Where(AppMatches).ToArray();
            SetAppsChecked(shown, !shown.All(c => c.appTitle.Checked));
        }

        void UpdateAppsSelection()
        {
            if (_appsHost == null) return;

            int selected = AllAppTiles().Count(c => c.appTitle.Checked);
            _appsSelected.Tone = selected > 0 ? LabelTone.Accent : LabelTone.Secondary;
            _appsSelected.Text = selected > 0
                ? string.Format(T("appsSelectedCount", "{0} selected"), selected)
                : T("appsNoneSelected", "No apps selected");
            _appsClear.Visible = selected > 0 || _appsFilterNeededOnly;
            if (_appsOnlyNeeded != null)
            {
                _appsOnlyNeeded.Visible = _appsAutoDetectedTags.Count > 0;
                _appsOnlyNeeded.Text = _appsFilterNeededOnly
                    ? T("appsShowAll", "Show all apps")
                    : string.Format(CultureInfo.InvariantCulture, T("appsShowNeededOnly", "Needed only ({0})"), _appsAutoDetectedTags.Count);
            }

            for (int i = 0; i < 4; i++)
            {
                AppCard[] all = AppTiles(i).ToArray();
                int on = all.Count(c => c.appTitle.Checked);
                _appsCatCounts[i].Text = on > 0
                    ? string.Format(T("appsCatSelected", "{0} of {1} selected"), on, all.Length)
                    : string.Format(T("appsCatTotal", "{0} apps"), all.Length);

                AppCard[] shown = all.Where(AppMatches).ToArray();
                _appsCatToggles[i].Text = shown.Length > 0 && shown.All(c => c.appTitle.Checked)
                    ? T("appsClearCategory", "Clear")
                    : T("appsSelectAll", "Select all");
            }
            LayoutAppsTab();
        }

        void LayoutAppsTab()
        {
            if (_appsLayingOut || _appsBar == null) return;
            Size area = appsTab.ClientSize;
            if (area.Width <= 0 || area.Height <= 0) return;
            _appsLayingOut = true;
            appsTab.SuspendLayout();
            try
            {
                int margin = Draw.SI(16), gap = Draw.SI(12), bh = Draw.SI(32);
                int innerW = area.Width - margin * 2;
                int y = margin;

                int rb = ButtonWidth(btnGetFeed, Draw.SI(110));
                int adb = _appsAutoDetectBtn != null ? ButtonWidth(_appsAutoDetectBtn, Draw.SI(150)) : 0;
                int upb = _appsUpdatesBtn != null ? ButtonWidth(_appsUpdatesBtn, Draw.SI(125)) : 0;
                int rightBtnsW = rb + (adb > 0 ? adb + Draw.SI(8) : 0) + (upb > 0 ? upb + Draw.SI(8) : 0);
                Size ts = appsTitle.GetPreferredSize(Size.Empty);
                Place(appsTitle, margin - Draw.SI(4), y + (bh - ts.Height) / 2, Math.Max(Draw.SI(80), Math.Min(ts.Width, innerW - rightBtnsW - gap)), ts.Height);
                int rx = area.Width - margin;
                Place(btnGetFeed, rx - rb, y, rb, bh);
                rx -= rb + Draw.SI(8);
                if (_appsUpdatesBtn != null)
                {
                    Place(_appsUpdatesBtn, rx - upb, y, upb, bh);
                    rx -= upb + Draw.SI(8);
                }
                if (_appsAutoDetectBtn != null)
                {
                    Place(_appsAutoDetectBtn, rx - adb, y, adb, bh);
                }
                y += bh + Draw.SI(10);

                int sh = _appsSearch.PreferredHeight;
                int sw = Math.Max(Draw.SI(160), Math.Min(Draw.SI(320), innerW / 2));
                Place(_appsSearch, margin, y + (bh - sh) / 2, sw, sh);
                int right = area.Width - margin;
                if (_appsClear.Visible)
                {
                    Size cs = _appsClear.GetPreferredSize(Size.Empty);
                    Place(_appsClear, right - cs.Width, y + (bh - cs.Height) / 2, cs.Width, cs.Height);
                    right -= cs.Width + Draw.SI(14);
                }
                if (_appsOnlyNeeded != null && _appsOnlyNeeded.Visible)
                {
                    Size ns = _appsOnlyNeeded.GetPreferredSize(Size.Empty);
                    Place(_appsOnlyNeeded, right - ns.Width, y + (bh - ns.Height) / 2, ns.Width, ns.Height);
                    right -= ns.Width + Draw.SI(14);
                }
                int lw = Math.Max(0, Math.Min(TextWidth(_appsSelected) + Draw.SI(4), right - margin - sw - gap));
                Place(_appsSelected, right - lw, y + (bh - Draw.SI(20)) / 2, lw, Draw.SI(20));
                y += bh + Draw.SI(10);

                int barH = LayoutAppsBar(innerW);
                int minHost = Draw.SI(160);
                int barY = Math.Max(y + minHost + gap, area.Height - margin - barH);
                Place(_appsBar, margin, barY, innerW, barH);
                Place(_appsHost, margin, y, innerW, barY - gap - y);
                appsTab.AutoScrollMinSize = new Size(0, y + minHost + gap + barH + margin);
            }
            finally
            {
                appsTab.ResumeLayout(false);
                _appsLayingOut = false;
            }
            LayoutAppsCards();
        }

        int AppsCategoryHeight(int category, int w)
        {
            int pad = Draw.SI(16), tg = Draw.SI(8), tileH = Draw.SI(44);
            int inner = w - pad * 2;
            int n = AppTiles(category).Count(AppMatches);
            int cols = Math.Max(1, (inner + tg) / (Math.Max(1, _appsTileW) + tg));
            int rows = (n + cols - 1) / cols;
            return pad + Draw.SI(34) + Math.Max(0, rows * (tileH + tg) - tg) + pad;
        }

        void LayoutAppsCards()
        {
            if (_appsHost == null || _appsLayingOut) return;
            int hostW = _appsHost.Width, hostH = _appsHost.Height;
            if (hostW <= 0 || hostH <= 0) return;
            _appsLayingOut = true;
            _appsHost.SuspendLayout();
            try
            {
                int gap = Draw.SI(12);
                bool any = AllAppTiles().Any();
                bool[] show = new bool[4];
                int total = 0;
                for (int i = 0; i < 4; i++)
                {
                    show[i] = AppTiles(i).Any(AppMatches);
                    if (show[i]) total += AppsCategoryHeight(i, hostW) + gap;
                }

                int w = hostW;
                if (total - gap > hostH)
                {
                    w = hostW - SystemInformation.VerticalScrollBarWidth - Draw.SI(4);
                    total = 0;
                    for (int i = 0; i < 4; i++) if (show[i]) total += AppsCategoryHeight(i, w) + gap;
                }

                int y = _appsHost.AutoScrollPosition.Y;
                for (int i = 0; i < 4; i++)
                {
                    _appsCats[i].Visible = show[i];
                    if (!show[i]) continue;
                    int h = AppsCategoryHeight(i, w);
                    Place(_appsCats[i], 0, y, w, h);
                    LayoutAppsCategory(i, w);
                    y += h + gap;
                }

                bool loadingShown = LayoutAppsLoading(any, hostW, hostH);
                _appsError.Visible = !any && !loadingShown;
                _appsNoMatch.Visible = any && !show.Any(s => s);
                if (_appsError.Visible) Place(_appsError, 0, 0, hostW, Math.Min(hostH, Draw.SI(120)));
                if (_appsNoMatch.Visible) Place(_appsNoMatch, 0, 0, hostW, Draw.SI(80));

                _appsHost.AutoScrollMinSize = new Size(0, Math.Max(0, total - gap));
            }
            finally
            {
                _appsHost.ResumeLayout(false);
                _appsLayingOut = false;
            }
        }

        void LayoutAppsCategory(int category, int w)
        {
            int pad = Draw.SI(16), tg = Draw.SI(8), tileH = Draw.SI(44);
            int inner = w - pad * 2;

            LinkLabel toggle = _appsCatToggles[category];
            Size ls = toggle.GetPreferredSize(Size.Empty);
            Place(toggle, w - pad - ls.Width, pad + (Draw.SI(24) - ls.Height) / 2, ls.Width, ls.Height);

            FluentLabel cap = _appsCatCaps[category], count = _appsCatCounts[category];
            int capW = Math.Min(TextWidth(cap) + Draw.SI(4), inner - ls.Width - Draw.SI(12));
            Place(cap, pad, pad, capW, Draw.SI(24));
            int cx = pad + capW + Draw.SI(10);
            Place(count, cx, pad + Draw.SI(4), Math.Max(0, w - pad - ls.Width - Draw.SI(12) - cx), Draw.SI(20));

            int cols = Math.Max(1, (inner + tg) / (Math.Max(1, _appsTileW) + tg));
            int tileW = (inner - (cols - 1) * tg) / cols;
            AppCard[] shown = AppTiles(category).Where(AppMatches).ToArray();
            int rows = (shown.Length + cols - 1) / cols;

            Panel group = _appsGroups[category];
            Place(group, pad, pad + Draw.SI(34), inner, Math.Max(0, rows * (tileH + tg) - tg));
            group.SuspendLayout();
            for (int i = 0; i < shown.Length; i++)
            {
                Rectangle r = new Rectangle((i % cols) * (tileW + tg), (i / cols) * (tileH + tg), tileW, tileH);
                if (shown[i].Bounds != r) shown[i].Bounds = r;
            }
            group.ResumeLayout(false);
        }

        int LayoutAppsBar(int w)
        {
            int pad = Draw.SI(16), inner = w - pad * 2, y = pad;
            int bh = Draw.SI(32), colGap = Draw.SI(28);

            int capH = setDownDirLbl.GetPreferredSize(Size.Empty).Height;
            int th = txtDownloadFolder.PreferredHeight;
            Size r64 = c64.GetPreferredSize(Size.Empty), r32 = c32.GetPreferredSize(Size.Empty);
            Size ai = cAutoInstall.GetPreferredSize(Size.Empty);
            int bitW = Math.Max(bitPref.GetPreferredSize(Size.Empty).Width, r64.Width + Draw.SI(16) + r32.Width);
            int browseW = Draw.SI(40);
            int folderMin = Draw.SI(260);
            bool oneRow = inner - bitW - ai.Width - colGap * 2 >= folderMin;

            int folderW = oneRow ? inner - bitW - ai.Width - colGap * 2 : inner;
            Size fs = setDownDirLbl.GetPreferredSize(Size.Empty);
            Place(setDownDirLbl, pad, y, Math.Min(fs.Width, folderW), capH);
            int iy = y + capH + Draw.SI(6);
            Place(txtDownloadFolder, pad, iy + (bh - th) / 2, folderW - browseW - Draw.SI(6), th);
            Place(changeDownDirB, pad + folderW - browseW, iy, browseW, bh);

            int bx, by;
            if (oneRow)
            {
                bx = pad + folderW + colGap;
                by = y;
            }
            else
            {
                bx = pad;
                by = iy + bh + Draw.SI(12);
            }
            Size bs = bitPref.GetPreferredSize(Size.Empty);
            Place(bitPref, bx, by, Math.Min(bs.Width, inner), capH);
            int ry = by + capH + Draw.SI(6);
            Place(c64, bx, ry + (bh - r64.Height) / 2, r64.Width, r64.Height);
            Place(c32, bx + r64.Width + Draw.SI(16), ry + (bh - r32.Height) / 2, r32.Width, r32.Height);

            int ax = oneRow ? bx + bitW + colGap : bx + bitW + colGap;
            if (!oneRow && ax + ai.Width > pad + inner) ax = pad + inner - ai.Width;
            Place(cAutoInstall, ax, ry + (bh - ai.Height) / 2, ai.Width, ai.Height);

            y = ry + bh + Draw.SI(14);

            int b1 = ButtonWidth(btnDownloadApps, Draw.SI(120)), b2 = ButtonWidth(goToDownloadsB, Draw.SI(120));
            int buttonsW = b1 + b2 + Draw.SI(8);
            bool stack = inner - buttonsW - Draw.SI(16) < Draw.SI(200);
            int statusW = stack ? inner : inner - buttonsW - Draw.SI(16);

            int wl = linkWarnings.Visible ? linkWarnings.GetPreferredSize(Size.Empty).Width : 0;
            int lh = Draw.SI(20);
            int statusTextWidth = Math.Max(0, statusW - (wl > 0 ? wl + Draw.SI(12) : 0));
            Rectangle statusBounds = new Rectangle(pad, y, statusTextWidth, lh);
            // This standard Label can retain its designer width after reparenting when placed
            // through the custom layout helper. Assign its bounds directly so AutoEllipsis
            // does not collapse the status to a few characters (for example, "Fi...").
            txtDownloadStatus.Bounds = statusBounds;
            if (wl > 0)
            {
                Size ws = linkWarnings.GetPreferredSize(Size.Empty);
                Place(linkWarnings, pad + statusW - ws.Width, y + (lh - ws.Height) / 2, ws.Width, ws.Height);
            }
            Place(progressDownloader, pad, y + lh + Draw.SI(4), statusW, Draw.SI(6));

            int buttonsY = stack ? y + lh + Draw.SI(20) : y + (lh + Draw.SI(10) - bh) / 2;
            if (!stack) buttonsY = Math.Max(y - Draw.SI(2), buttonsY);
            Place(btnDownloadApps, pad + inner - b1, buttonsY, b1, bh);
            Place(goToDownloadsB, pad + inner - b1 - Draw.SI(8) - b2, buttonsY, b2, bh);

            int bottom = Math.Max(y + lh + Draw.SI(10), buttonsY + bh);
            return bottom + pad;
        }
    }
}
