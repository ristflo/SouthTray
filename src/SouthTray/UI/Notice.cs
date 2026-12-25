using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace SouthTray
{
    // They look like those of CopyFixPaste (its FlashNotificationWindow): a rounded box in a muted, slightly see-through
    // colour with a short semibold text, 20 px from the corner of the work area. They never take the focus. Yellow while
    // connecting, green for two seconds once connected, red for a connection that broke - that one stays until clicked.
    enum NoticeKind { Wait, Done, Problem }
    sealed class Notice : Form
    {
        public const int DoneMs = 2000;                        // how long CopyFixPaste shows a success
        const float Edge = 20, MinW = 200, MaxW = 380, PadX = 12, PadY = 10, Radius = 8, TextPx = 12, Gap = 8, CrossBox = 18;
        string text = ""; NoticeKind kind; Rectangle area; bool placed;
        readonly System.Windows.Forms.Timer close = new System.Windows.Forms.Timer();
        public Action Clicked;

        public Notice()
        {
            FormBorderStyle = FormBorderStyle.None; ShowInTaskbar = false; StartPosition = FormStartPosition.Manual; AutoScaleMode = AutoScaleMode.None;
            Text = "SouthTray"; Cursor = Cursors.Hand;
            close.Tick += delegate { close.Stop(); Vanish(); };
            MouseClick += delegate { if (Clicked != null) Clicked(); };
        }
        protected override bool ShowWithoutActivation { get { return true; } }
        protected override CreateParams CreateParams
        {
            get { CreateParams p = base.CreateParams; p.ExStyle |= 0x80000 | 0x8000000 | 0x80 | 0x8; return p; }      // layered, never active, no Alt+Tab, topmost
        }
        protected override void WndProc(ref Message m)
        {
            if (m.Msg == 0x21) { m.Result = (IntPtr)3; return; }             // WM_MOUSEACTIVATE: a click does not activate it
            base.WndProc(ref m);
        }
        protected override void Dispose(bool disposing) { if (disposing) close.Dispose(); base.Dispose(disposing); }

        public NoticeKind Kind { get { return kind; } }
        public string ShownText { get { return Visible ? text : ""; } }
        // shows the text (or changes it); ms: closes by itself after that time, 0: stays
        public void Set(string newText, NoticeKind newKind, int ms, int above)
        {
            if (Visible && newText == text && newKind == kind && ms == 0) { Place(above); return; }
            text = newText; kind = newKind;
            if (!placed) { placed = true; area = AreaInUse(); }
            close.Stop();
            Draw(above);
            if (!Visible) Show();
            if (ms > 0) { close.Interval = ms; close.Start(); }
        }
        public void Vanish() { close.Stop(); placed = false; if (Visible) Hide(); }
        public void Place(int above) { if (!IsHandleCreated) return; Point p = Where(above); if (p != Location) Location = p; }
        // free space to keep at the bottom for a notification below this one
        public int Taken { get { return Visible ? Height + (int)Math.Round(Gap * Scale_) : 0; } }

        [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
        // the screen the user works on: that of the window in front
        static Rectangle AreaInUse()
        {
            IntPtr w = GetForegroundWindow();
            return (w != IntPtr.Zero ? Screen.FromHandle(w) : Screen.PrimaryScreen).WorkingArea;
        }
        static float scale;
        static float Scale_ { get { if (scale == 0) using (Graphics g = Graphics.FromHwnd(IntPtr.Zero)) scale = g.DpiX / 96f; return scale; } }
        Point Where(int above) { int e = (int)Math.Round(Edge * Scale_); return new Point(area.Right - Width - e, Math.Max(area.Top, area.Bottom - Height - e - above)); }

        // CopyFixPaste's colours (success, on the clipboard only, error)
        public static void Palette(NoticeKind k, out Color back, out Color fore)
        {
            back = k == NoticeKind.Done ? Color.FromArgb(0xEE, 0x2E, 0x6B, 0x3A) : k == NoticeKind.Wait ? Color.FromArgb(0xF2, 0xDD, 0xC2, 0x6E) : Color.FromArgb(0xEE, 0xB0, 0x4A, 0x45);
            fore = k == NoticeKind.Wait ? Color.FromArgb(0x3D, 0x32, 0x12) : Color.White;
        }
        public static Bitmap Picture(string text, NoticeKind kind, float f)
        {
            Color back, fore; Palette(kind, out back, out fore);
            float cross = kind == NoticeKind.Problem ? CrossBox * f : 0;     // room for the "x" of the one that has to be closed
            using (Font font = new Font("Segoe UI Semibold", TextPx * f, FontStyle.Regular, GraphicsUnit.Pixel))
            using (StringFormat sf = new StringFormat(StringFormat.GenericTypographic))
            {
                SizeF t;
                using (Bitmap one = new Bitmap(1, 1)) using (Graphics g = Graphics.FromImage(one)) { g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.AntiAliasGridFit; t = g.MeasureString(text, font, new SizeF((MaxW - 2 * PadX) * f - cross, 4000), sf); }
                int w = (int)Math.Ceiling(Math.Max(MinW * f, t.Width + 2 * PadX * f + cross + 1)), h = (int)Math.Ceiling(t.Height + 2 * PadY * f);
                Bitmap b = new Bitmap(w, h, System.Drawing.Imaging.PixelFormat.Format32bppPArgb);
                using (Graphics g = Graphics.FromImage(b))
                using (GraphicsPath p = new GraphicsPath())
                using (SolidBrush bb = new SolidBrush(back)) using (SolidBrush fb = new SolidBrush(fore))
                {
                    g.SmoothingMode = SmoothingMode.AntiAlias; g.PixelOffsetMode = PixelOffsetMode.HighQuality; g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.AntiAliasGridFit;
                    float d = 2 * Radius * f;
                    p.AddArc(0, 0, d, d, 180, 90); p.AddArc(w - d, 0, d, d, 270, 90); p.AddArc(w - d, h - d, d, d, 0, 90); p.AddArc(0, h - d, d, d, 90, 90); p.CloseFigure();
                    g.FillPath(bb, p);
                    g.DrawString(text, font, fb, new RectangleF((float)Math.Floor((w - cross - t.Width) / 2), PadY * f, t.Width + 1, t.Height + 1), sf);
                    if (cross > 0)
                        using (Pen pen = new Pen(fore, 1.5f * f))
                        {
                            float x = w - (PadX + 8) * f, y = (PadY + 4) * f, z = 8 * f;
                            g.DrawLine(pen, x, y, x + z, y + z); g.DrawLine(pen, x + z, y, x, y + z);
                        }
                }
                return b;
            }
        }

        [StructLayout(LayoutKind.Sequential)] struct PT { public int X, Y; }
        [StructLayout(LayoutKind.Sequential, Pack = 1)] struct BLEND { public byte Op, Flags, Alpha, Format; }
        [DllImport("user32.dll", SetLastError = true)] static extern bool UpdateLayeredWindow(IntPtr h, IntPtr dst, ref PT pos, ref PT size, IntPtr src, ref PT from, int key, ref BLEND blend, int flags);
        [DllImport("gdi32.dll")] static extern IntPtr CreateCompatibleDC(IntPtr dc);
        [DllImport("gdi32.dll")] static extern bool DeleteDC(IntPtr dc);
        [DllImport("gdi32.dll")] static extern IntPtr SelectObject(IntPtr dc, IntPtr o);
        [DllImport("gdi32.dll")] static extern bool DeleteObject(IntPtr o);
        void Draw(int above)
        {
            using (Bitmap b = Picture(text, kind, Scale_))
            {
                Size = b.Size; Location = Where(above);
                IntPtr dc = CreateCompatibleDC(IntPtr.Zero), bits = b.GetHbitmap(Color.FromArgb(0)), old = SelectObject(dc, bits);
                try
                {
                    PT pos, size, from; pos.X = Left; pos.Y = Top; size.X = b.Width; size.Y = b.Height; from.X = from.Y = 0;
                    BLEND bl; bl.Op = 0; bl.Flags = 0; bl.Alpha = 255; bl.Format = 1;
                    UpdateLayeredWindow(Handle, IntPtr.Zero, ref pos, ref size, dc, ref from, 0, ref bl, 2);
                }
                finally { SelectObject(dc, old); DeleteObject(bits); DeleteDC(dc); }
            }
        }
    }
}
