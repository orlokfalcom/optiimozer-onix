using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;

namespace Optimizer {
    /// <summary>
    /// Owner-drawn Fluent findings list for the Failure Detection & Auto-Repair engine.
    /// Displays checkable rows with severity pills, category tags, titles, root-cause summaries, and status badges.
    /// </summary>
    internal sealed class FaultList : ScrollableControl, IThemeable {
        readonly List<FaultFinding> _items = new List<FaultFinding>();
        int _hover = -1;
        int _selected = -1;
        string _emptyText = string.Empty;

        internal event EventHandler SelectionChanged;
        internal event EventHandler CheckedChanged;
        internal event EventHandler<FaultFinding> ItemActivated;

        public FaultList()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer
                | ControlStyles.ResizeRedraw | ControlStyles.Selectable, true);
            TabStop = true;
            AutoScroll = true;
        }

        internal IList<FaultFinding> Items { get { return _items; } }

        internal int RowHeight { get { return Draw.SI(58); } }

        internal FaultFinding SelectedFinding
        {
            get { return _selected >= 0 && _selected < _items.Count ? _items[_selected] : null; }
        }

        [Browsable(false), DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
        public string EmptyText
        {
            get { return _emptyText; }
            set { _emptyText = value ?? string.Empty; Invalidate(); }
        }

        internal void SetItems(IEnumerable<FaultFinding> items, string keepSelectedId = null)
        {
            _items.Clear();
            if (items != null) _items.AddRange(items);
            _hover = -1;
            _selected = -1;

            if (!string.IsNullOrEmpty(keepSelectedId))
            {
                for (int i = 0; i < _items.Count; i++)
                {
                    if (string.Equals(_items[i].Id, keepSelectedId, StringComparison.Ordinal))
                    {
                        _selected = i;
                        break;
                    }
                }
            }
            if (_selected < 0 && _items.Count > 0) _selected = 0;

            AutoScrollMinSize = new Size(0, _items.Count * RowHeight + Draw.SI(4));
            Invalidate();
            SelectionChanged?.Invoke(this, EventArgs.Empty);
            CheckedChanged?.Invoke(this, EventArgs.Empty);
        }

        internal void SetAllChecked(bool on)
        {
            bool changed = false;
            foreach (FaultFinding f in _items)
            {
                if (!f.CanAutoFix) continue;
                if (f.Selected != on)
                {
                    f.Selected = on;
                    changed = true;
                }
            }
            if (!changed) return;
            Invalidate();
            CheckedChanged?.Invoke(this, EventArgs.Empty);
        }

        public void ApplyTheme(Palette palette)
        {
            BackColor = Parent != null ? Parent.BackColor : palette.Layer1;
            ThemeManager.ThemeScrollbars(this);
            Invalidate();
        }

        protected override void OnScroll(ScrollEventArgs se) { base.OnScroll(se); Invalidate(); }
        protected override void OnMouseWheel(MouseEventArgs e) { base.OnMouseWheel(e); Invalidate(); }

        int RowAt(Point pt)
        {
            int y = pt.Y - AutoScrollPosition.Y;
            if (y < 0) return -1;
            int idx = y / RowHeight;
            return idx >= 0 && idx < _items.Count ? idx : -1;
        }

        Rectangle CheckRectForRow(int rowTop)
        {
            int box = Draw.SI(16);
            return new Rectangle(Draw.SI(10), rowTop + (RowHeight - box) / 2, box, box);
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            int idx = RowAt(e.Location);
            if (idx != _hover)
            {
                _hover = idx;
                Cursor = idx >= 0 ? Cursors.Hand : Cursors.Default;
                Invalidate();
            }
            base.OnMouseMove(e);
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            if (_hover != -1) { _hover = -1; Cursor = Cursors.Default; Invalidate(); }
            base.OnMouseLeave(e);
        }

        protected override void OnMouseDown(MouseEventArgs e)
        {
            base.OnMouseDown(e);
            Focus();
            int idx = RowAt(e.Location);
            if (idx < 0) return;

            int rowTop = idx * RowHeight + AutoScrollPosition.Y;
            Rectangle checkHit = Rectangle.Inflate(CheckRectForRow(rowTop), Draw.SI(8), Draw.SI(12));
            if (e.Button == MouseButtons.Left && checkHit.Contains(e.Location) && _items[idx].CanAutoFix)
            {
                _items[idx].Selected = !_items[idx].Selected;
                CheckedChanged?.Invoke(this, EventArgs.Empty);
            }

            if (_selected != idx)
            {
                _selected = idx;
                SelectionChanged?.Invoke(this, EventArgs.Empty);
            }
            Invalidate();
        }

        protected override void OnMouseDoubleClick(MouseEventArgs e)
        {
            base.OnMouseDoubleClick(e);
            int idx = RowAt(e.Location);
            if (idx >= 0) ItemActivated?.Invoke(this, _items[idx]);
        }

        protected override bool IsInputKey(Keys keyData)
        {
            Keys k = keyData & Keys.KeyCode;
            return k == Keys.Up || k == Keys.Down || base.IsInputKey(keyData);
        }

        protected override void OnKeyDown(KeyEventArgs e)
        {
            if (_items.Count == 0) { base.OnKeyDown(e); return; }
            if (e.KeyCode == Keys.Down && _selected < _items.Count - 1)
            {
                _selected++;
                EnsureRowVisible(_selected);
                SelectionChanged?.Invoke(this, EventArgs.Empty);
                Invalidate();
                e.Handled = true;
            }
            else if (e.KeyCode == Keys.Up && _selected > 0)
            {
                _selected--;
                EnsureRowVisible(_selected);
                SelectionChanged?.Invoke(this, EventArgs.Empty);
                Invalidate();
                e.Handled = true;
            }
            else if (e.KeyCode == Keys.Space && _selected >= 0 && _items[_selected].CanAutoFix)
            {
                _items[_selected].Selected = !_items[_selected].Selected;
                CheckedChanged?.Invoke(this, EventArgs.Empty);
                Invalidate();
                e.Handled = true;
            }
            else if (e.KeyCode == Keys.Enter && _selected >= 0)
            {
                ItemActivated?.Invoke(this, _items[_selected]);
                e.Handled = true;
            }
            else
            {
                base.OnKeyDown(e);
            }
        }

        void EnsureRowVisible(int idx)
        {
            int y = idx * RowHeight;
            int top = -AutoScrollPosition.Y;
            if (y < top) AutoScrollPosition = new Point(0, y);
            else if (y + RowHeight > top + ClientSize.Height) AutoScrollPosition = new Point(0, y + RowHeight - ClientSize.Height);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Palette p = ThemeManager.Current;
            Graphics g = e.Graphics;
            Color back = Parent != null ? Parent.BackColor : p.Layer1;
            g.Clear(back);

            Font titleFont = Typography.Get(10f, Typography.Weight.Semibold);
            Font subFont = Typography.Get(8.75f, Typography.Weight.Regular);
            Font pillFont = Typography.Get(8f, Typography.Weight.Semibold);

            if (_items.Count == 0)
            {
                TextRenderer.DrawText(g, _emptyText, Typography.Get(10f, Typography.Weight.Regular),
                    new Rectangle(Draw.SI(16), 0, Math.Max(1, ClientSize.Width - Draw.SI(32)), ClientSize.Height),
                    p.TextSecondary,
                    TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix);
                return;
            }

            int scrollY = AutoScrollPosition.Y;
            int rowH = RowHeight;
            int w = ClientSize.Width;

            for (int i = 0; i < _items.Count; i++)
            {
                int top = i * rowH + scrollY;
                if (top + rowH < 0) continue;
                if (top > ClientSize.Height) break;

                FaultFinding f = _items[i];
                Rectangle rowRect = new Rectangle(Draw.SI(2), top + Draw.SI(2), Math.Max(1, w - Draw.SI(4)), rowH - Draw.SI(4));

                g.SmoothingMode = SmoothingMode.AntiAlias;
                bool sel = i == _selected;
                bool hov = i == _hover;
                if (sel || hov)
                {
                    Color fill = sel
                        ? ColorMath.Blend(back, p.Accent, p.IsDark ? 0.16 : 0.10)
                        : ColorMath.Blend(back, p.TextPrimary, p.IsDark ? 0.055 : 0.035);
                    using (GraphicsPath rp = Draw.RoundedRect(rowRect, Draw.S(6)))
                    using (SolidBrush rb = new SolidBrush(fill))
                    {
                        g.FillPath(rb, rp);
                    }
                    if (sel)
                    {
                        using (GraphicsPath rp = Draw.RoundedRect(new RectangleF(rowRect.X + 0.5f, rowRect.Y + 0.5f, rowRect.Width - 1f, rowRect.Height - 1f), Draw.S(6)))
                        using (Pen sp = new Pen(ColorMath.Blend(p.Accent, back, 0.35), 1f))
                        {
                            g.DrawPath(sp, rp);
                        }
                    }
                }

                // Checkbox
                Rectangle cbRect = CheckRectForRow(top);
                RectangleF cbf = new RectangleF(cbRect.X, cbRect.Y, cbRect.Width, cbRect.Height);
                bool canCheck = f.CanAutoFix;
                bool checkedOn = canCheck && f.Selected;
                using (GraphicsPath cp = Draw.RoundedRect(cbf, Draw.S(3.5f)))
                {
                    if (f.Status == FaultStatus.Fixed)
                    {
                        using (SolidBrush sb = new SolidBrush(Tones.Success(p))) g.FillPath(sb, cp);
                    }
                    else if (checkedOn)
                    {
                        using (SolidBrush sb = new SolidBrush(p.Accent)) g.FillPath(sb, cp);
                    }
                    else
                    {
                        using (Pen op = new Pen(canCheck ? p.TextSecondary : p.TextDisabled, Draw.S(1))) g.DrawPath(op, cp);
                    }
                }
                if (checkedOn || f.Status == FaultStatus.Fixed)
                {
                    using (Pen mark = new Pen(f.Status == FaultStatus.Fixed ? Color.White : p.OnAccent, Draw.S(1.6f)) { StartCap = LineCap.Round, EndCap = LineCap.Round, LineJoin = LineJoin.Round })
                    {
                        g.DrawLines(mark, new[]
                        {
                            new PointF(cbf.X + cbf.Width * 0.24f, cbf.Y + cbf.Height * 0.52f),
                            new PointF(cbf.X + cbf.Width * 0.43f, cbf.Y + cbf.Height * 0.70f),
                            new PointF(cbf.X + cbf.Width * 0.76f, cbf.Y + cbf.Height * 0.32f)
                        });
                    }
                }

                // Severity pill
                string sevText;
                Color sevColor;
                if (f.Status == FaultStatus.Fixed)
                {
                    sevText = "FIXED";
                    sevColor = Tones.Success(p);
                }
                else if (f.Severity == FaultSeverity.Critical)
                {
                    sevText = "CRITICAL";
                    sevColor = p.Danger;
                }
                else if (f.Severity == FaultSeverity.Warning)
                {
                    sevText = "WARNING";
                    sevColor = Tones.Warning(p);
                }
                else
                {
                    sevText = "INFO";
                    sevColor = p.AccentText;
                }

                int pillX = cbRect.Right + Draw.SI(10);
                int pillW = Draw.SI(68);
                int pillH = Draw.SI(20);
                Rectangle pillRect = new Rectangle(pillX, top + (rowH - pillH) / 2, pillW, pillH);
                using (GraphicsPath pp = Draw.RoundedRect(pillRect, Draw.S(4)))
                using (SolidBrush pb = new SolidBrush(ColorMath.Blend(back, sevColor, p.IsDark ? 0.22 : 0.14)))
                {
                    g.FillPath(pb, pp);
                }
                g.SmoothingMode = SmoothingMode.None;
                TextRenderer.DrawText(g, sevText, pillFont, pillRect, sevColor,
                    TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix);

                // Status tag on right
                string rightBadge;
                Color rightColor;
                if (f.Status == FaultStatus.Fixed)
                {
                    rightBadge = "Auto-Fixed";
                    rightColor = Tones.Success(p);
                }
                else if (f.Status == FaultStatus.Fixing)
                {
                    rightBadge = "Fixing...";
                    rightColor = p.AccentText;
                }
                else if (f.Status == FaultStatus.Simulated)
                {
                    rightBadge = "Dry-Run";
                    rightColor = p.AccentText;
                }
                else if (f.Status == FaultStatus.Failed)
                {
                    rightBadge = "Failed";
                    rightColor = p.Danger;
                }
                else if (f.Safety == FixSafety.SafeAuto)
                {
                    rightBadge = "Safe Auto-Fix";
                    rightColor = Tones.Success(p);
                }
                else if (f.Safety == FixSafety.Moderate)
                {
                    rightBadge = "Guided Fix";
                    rightColor = Tones.Warning(p);
                }
                else
                {
                    rightBadge = "Manual";
                    rightColor = p.TextSecondary;
                }

                int badgeW = Draw.SI(96);
                Rectangle rightRect = new Rectangle(rowRect.Right - badgeW - Draw.SI(10), top + Draw.SI(8), badgeW, Draw.SI(20));
                TextRenderer.DrawText(g, rightBadge, pillFont, rightRect, rightColor,
                    TextFormatFlags.Right | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix);

                Rectangle catRect = new Rectangle(rowRect.Right - badgeW - Draw.SI(10), top + Draw.SI(30), badgeW, Draw.SI(18));
                TextRenderer.DrawText(g, CategoryLabel(f.Category), subFont, catRect, p.TextSecondary,
                    TextFormatFlags.Right | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);

                // Title + subtitle
                int textX = pillRect.Right + Draw.SI(12);
                int textW = Math.Max(Draw.SI(80), rightRect.Left - textX - Draw.SI(10));
                Rectangle titleRect = new Rectangle(textX, top + Draw.SI(8), textW, Draw.SI(22));
                Rectangle subRect = new Rectangle(textX, top + Draw.SI(30), textW, Draw.SI(20));

                TextRenderer.DrawText(g, f.Title ?? string.Empty, titleFont, titleRect,
                    f.Status == FaultStatus.Fixed ? p.TextSecondary : p.TextPrimary,
                    TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);

                string subLine = f.Status == FaultStatus.Fixed && !string.IsNullOrWhiteSpace(f.FixResultMessage)
                    ? f.FixResultMessage
                    : (f.RootCause ?? f.Description ?? string.Empty);

                TextRenderer.DrawText(g, subLine, subFont, subRect, p.TextSecondary,
                    TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
            }
        }

        static string CategoryLabel(FaultCategory cat)
        {
            switch (cat)
            {
                case FaultCategory.AppRuntime: return "App Runtime";
                case FaultCategory.SystemPolicies: return "Policies";
                case FaultCategory.WindowsServices: return "Services";
                case FaultCategory.NetworkStack: return "Network";
                case FaultCategory.RegistryAndShell: return "Registry";
                case FaultCategory.SystemIntegrity: return "System";
                case FaultCategory.StorageAndCache: return "Storage";
                case FaultCategory.PosixSystem: return "POSIX";
                default: return cat.ToString();
            }
        }
    }
}
