using System;
using System.Drawing;
using System.Windows.Forms;

namespace GnyidaUI
{
    internal sealed class MainForm : Form
    {
        public MainForm()
        {
            Text = "Gnyida";
            StartPosition = FormStartPosition.CenterScreen;
            ClientSize = new Size(1040, 680);
            MinimumSize = new Size(860, 560);
            BackColor = Theme.Background;
            ForeColor = Theme.Text;
            Icon = SystemIcons.Shield;
            Controls.Add(new Stage { Dock = DockStyle.Fill });
        }
    }
}
