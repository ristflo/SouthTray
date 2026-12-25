using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Windows.Forms;

namespace SouthTray
{
    // asks for the NordVPN service credentials (Nord Account > NordVPN > Set up NordVPN manually > Service credentials)
    sealed class CredentialsForm : Form
    {
        readonly TextBox tbUser = new TextBox(), tbPass = new TextBox();
        public string User { get { return tbUser.Text.Trim(); } }
        public string Password { get { return tbPass.Text.Trim(); } }

        public CredentialsForm(string user)
        {
            Text = "SouthTray - NordVPN service credentials"; Font = new Font("Segoe UI", 9f);
            try { Icon = Icon.ExtractAssociatedIcon(Paths.Self); } catch { }
            AutoScaleDimensions = new SizeF(7f, 15f); AutoScaleMode = AutoScaleMode.Font;
            FormBorderStyle = FormBorderStyle.FixedDialog; MaximizeBox = false; MinimizeBox = false; ShowInTaskbar = false; TopMost = true;
            StartPosition = FormStartPosition.CenterScreen; AutoSize = true; AutoSizeMode = AutoSizeMode.GrowAndShrink; Padding = new Padding(12);
            TableLayoutPanel t = new TableLayoutPanel(); t.AutoSize = true; t.ColumnCount = 2; t.Dock = DockStyle.Fill;
            t.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize)); t.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 260f));
            Label info = new Label(); info.AutoSize = true; info.MaximumSize = new Size(360, 0); info.Margin = new Padding(0, 0, 0, 8);
            info.Text = "SouthTray asks for these (not NordVPN, not OpenVPN): OpenVPN needs the service credentials of your Nord account - " +
                        "not your e-mail address and password. You find them in Nord Account > NordVPN > Set up NordVPN manually > Service credentials. " +
                        "SouthTray stores them for your Windows account only (encrypted with DPAPI) and gives them only to the openvpn it started.";
            t.Controls.Add(info, 0, 0); t.SetColumnSpan(info, 2);
            Button link = new Button(); link.Text = "Open Nord Account"; link.AutoSize = true; link.AutoSizeMode = AutoSizeMode.GrowAndShrink; link.Padding = new Padding(6, 0, 6, 0); link.Margin = new Padding(0, 0, 0, 10);
            link.Click += delegate { try { using (Process.Start("https://my.nordaccount.com/dashboard/nordvpn/manual-configuration/")) { } } catch { } };
            t.Controls.Add(link, 0, 1); t.SetColumnSpan(link, 2);
            Label lu = new Label(); lu.Text = "Username"; lu.AutoSize = true; lu.Anchor = AnchorStyles.Left; lu.Margin = new Padding(0, 0, 10, 0);
            Label lp = new Label(); lp.Text = "Password"; lp.AutoSize = true; lp.Anchor = AnchorStyles.Left; lp.Margin = new Padding(0, 0, 10, 0);
            tbUser.Dock = DockStyle.Fill; tbUser.Text = user ?? ""; tbPass.Dock = DockStyle.Fill; tbPass.UseSystemPasswordChar = true;
            t.Controls.Add(lu, 0, 2); t.Controls.Add(tbUser, 1, 2); t.Controls.Add(lp, 0, 3); t.Controls.Add(tbPass, 1, 3);
            FlowLayoutPanel buttons = new FlowLayoutPanel(); buttons.AutoSize = true; buttons.FlowDirection = FlowDirection.RightToLeft; buttons.Dock = DockStyle.Fill; buttons.Margin = new Padding(0, 10, 0, 0);
            Button ok = new Button(); ok.Text = "Save"; ok.DialogResult = DialogResult.OK; ok.AutoSize = true;
            Button cancel = new Button(); cancel.Text = "Cancel"; cancel.DialogResult = DialogResult.Cancel; cancel.AutoSize = true;
            buttons.Controls.Add(cancel); buttons.Controls.Add(ok);
            if (!string.IsNullOrEmpty(user))
            {   // saved ones: they can be deleted here (the caller does it on DialogResult.Abort)
                Button forget = new Button(); forget.Text = "Forget saved credentials"; forget.DialogResult = DialogResult.Abort; forget.AutoSize = true; forget.Margin = new Padding(3, 3, 24, 3);
                buttons.Controls.Add(forget);
            }
            t.Controls.Add(buttons, 0, 4); t.SetColumnSpan(buttons, 2);
            Controls.Add(t);
            AcceptButton = ok; CancelButton = cancel;
            FormClosing += delegate(object s, FormClosingEventArgs e)
            {
                if (DialogResult == DialogResult.OK && (User.Length == 0 || Password.Length == 0)) { e.Cancel = true; MessageBox.Show(this, "Enter both, username and password.", "SouthTray"); }
            };
            Shown += delegate { if (tbUser.Text.Length > 0) tbPass.Focus(); else tbUser.Focus(); };
        }
    }

    // "Remove ..." in the window: the entries of bypass-networks.txt, each with a tick box; the ticked ones are removed
    sealed class BypassRemoveForm : Form
    {
        readonly CheckedListBox list = new CheckedListBox();
        readonly List<string> names = new List<string>();
        public List<string> Chosen
        {
            get { List<string> r = new List<string>(); foreach (int i in list.CheckedIndices) r.Add(names[i]); return r; }
        }

        public BypassRemoveForm(List<RouteEntry> entries, bool only)
        {
            Text = "SouthTray - remove networks"; Font = new Font("Segoe UI", 9f);
            try { Icon = Icon.ExtractAssociatedIcon(Paths.Self); } catch { }
            AutoScaleDimensions = new SizeF(7f, 15f); AutoScaleMode = AutoScaleMode.Font;
            FormBorderStyle = FormBorderStyle.FixedDialog; MaximizeBox = false; MinimizeBox = false; ShowInTaskbar = false; TopMost = true;
            StartPosition = FormStartPosition.CenterScreen; AutoSize = true; AutoSizeMode = AutoSizeMode.GrowAndShrink; Padding = new Padding(12);
            TableLayoutPanel t = new TableLayoutPanel(); t.AutoSize = true; t.ColumnCount = 1; t.Dock = DockStyle.Fill;
            Label info = new Label(); info.AutoSize = true; info.MaximumSize = new Size(420, 0); info.Margin = new Padding(0, 0, 0, 8);
            info.Text = "Tick the entries to remove from the list of networks, for both choices of what goes through the tunnel. While " +
                        "OpenVPN is connected, a removed entry that was ticked " + (only ? "goes out directly" : "goes back into the tunnel") + " at once.";
            t.Controls.Add(info);
            list.CheckOnClick = true; list.IntegralHeight = false; list.Size = new Size(420, Math.Min(12, Math.Max(4, entries.Count)) * (Font.Height + 2) + 6);
            list.HorizontalScrollbar = true; list.Margin = new Padding(0, 0, 0, 4);
            foreach (RouteEntry e in entries) { names.Add(e.Name); list.Items.Add(e.Name + "  -  " + e.Details + (e.IsSelected(only) ? "" : "  (unticked)")); }
            t.Controls.Add(list);
            FlowLayoutPanel buttons = new FlowLayoutPanel(); buttons.AutoSize = true; buttons.FlowDirection = FlowDirection.RightToLeft; buttons.Dock = DockStyle.Fill; buttons.Margin = new Padding(0, 8, 0, 0);
            Button ok = new Button(); ok.Text = "Remove"; ok.DialogResult = DialogResult.OK; ok.AutoSize = true; ok.Enabled = false;
            Button cancel = new Button(); cancel.Text = "Cancel"; cancel.DialogResult = DialogResult.Cancel; cancel.AutoSize = true;
            Button edit = new Button(); edit.Text = "Edit the file"; edit.AutoSize = true; edit.Margin = new Padding(3, 3, 24, 3);
            edit.Click += delegate
            {   // the window reads the file again when it opens next
                try
                {
                    if (!File.Exists(RouteList.FilePath)) RouteList.Save(entries);
                    using (Process.Start(Path.Combine(Environment.SystemDirectory, "notepad.exe"), "\"" + RouteList.FilePath + "\"")) { }
                    DialogResult = DialogResult.Cancel;
                }
                catch (Exception ex) { MessageBox.Show(this, "The file could not be opened: " + ex.Message, "SouthTray"); }
            };
            buttons.Controls.Add(cancel); buttons.Controls.Add(ok); buttons.Controls.Add(edit);
            t.Controls.Add(buttons);
            Controls.Add(t);
            CancelButton = cancel;
            // the count of ticked entries changes only after ItemCheck: look once the click is handled
            list.ItemCheck += delegate { BeginInvoke((MethodInvoker)delegate { ok.Enabled = list.CheckedIndices.Count > 0; ok.Text = list.CheckedIndices.Count > 1 ? "Remove " + list.CheckedIndices.Count : "Remove"; }); };
        }
    }
}
