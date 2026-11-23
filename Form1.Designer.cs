
namespace APP___IpScanner
{
    partial class mainWindow
    {
        /// <summary>
        /// Required designer variable.
        /// </summary>
        private System.ComponentModel.IContainer components = null;

        /// <summary>
        /// Clean up any resources being used.
        /// </summary>
        /// <param name="disposing">true if managed resources should be disposed; otherwise, false.</param>
        protected override void Dispose(bool disposing)
        {
            if (disposing && (components != null))
            {
                components.Dispose();
            }
            base.Dispose(disposing);
        }

        #region Windows Form Designer generated code

        /// <summary>
        /// Required method for Designer support - do not modify
        /// the contents of this method with the code editor.
        /// </summary>
        private void InitializeComponent()
        {
            System.ComponentModel.ComponentResourceManager resources = new System.ComponentModel.ComponentResourceManager(typeof(mainWindow));
            this.startRangeBox = new System.Windows.Forms.TextBox();
            this.iPseparator = new System.Windows.Forms.Label();
            this.label1 = new System.Windows.Forms.Label();
            this.startButton = new System.Windows.Forms.Button();
            this.stopButton = new System.Windows.Forms.Button();
            this.saveResults = new System.Windows.Forms.Button();
            this.EndRangeBox = new System.Windows.Forms.TextBox();
            this.resultList = new System.Windows.Forms.DataGridView();
            this.IP = new System.Windows.Forms.DataGridViewTextBoxColumn();
            this.ping = new System.Windows.Forms.DataGridViewTextBoxColumn();
            this.MAC = new System.Windows.Forms.DataGridViewTextBoxColumn();
            this.vendor = new System.Windows.Forms.DataGridViewTextBoxColumn();
            this.progressBar1 = new System.Windows.Forms.ProgressBar();
            this.IPInfoLabel = new System.Windows.Forms.Label();
            this.IPlabel = new System.Windows.Forms.Label();
            ((System.ComponentModel.ISupportInitialize)(this.resultList)).BeginInit();
            this.SuspendLayout();
            // 
            // startRangeBox
            // 
            this.startRangeBox.Location = new System.Drawing.Point(14, 80);
            this.startRangeBox.Margin = new System.Windows.Forms.Padding(3, 4, 3, 4);
            this.startRangeBox.Name = "startRangeBox";
            this.startRangeBox.Size = new System.Drawing.Size(146, 26);
            this.startRangeBox.TabIndex = 1;
            this.startRangeBox.Text = "1.1.1.1";
            this.startRangeBox.Leave += new System.EventHandler(this.startRangeBox_Leave);
            // 
            // iPseparator
            // 
            this.iPseparator.Anchor = ((System.Windows.Forms.AnchorStyles)((System.Windows.Forms.AnchorStyles.Bottom | System.Windows.Forms.AnchorStyles.Left)));
            this.iPseparator.AutoSize = true;
            this.iPseparator.Location = new System.Drawing.Point(166, 84);
            this.iPseparator.Name = "iPseparator";
            this.iPseparator.Size = new System.Drawing.Size(14, 20);
            this.iPseparator.TabIndex = 3;
            this.iPseparator.Text = "-";
            // 
            // label1
            // 
            this.label1.AutoSize = true;
            this.label1.Location = new System.Drawing.Point(14, 56);
            this.label1.Name = "label1";
            this.label1.Size = new System.Drawing.Size(61, 20);
            this.label1.TabIndex = 4;
            this.label1.Text = "Range:";
            // 
            // startButton
            // 
            this.startButton.AutoSizeMode = System.Windows.Forms.AutoSizeMode.GrowAndShrink;
            this.startButton.Location = new System.Drawing.Point(14, 14);
            this.startButton.Margin = new System.Windows.Forms.Padding(3, 4, 3, 4);
            this.startButton.Name = "startButton";
            this.startButton.Size = new System.Drawing.Size(119, 40);
            this.startButton.TabIndex = 5;
            this.startButton.Text = "Start scan";
            this.startButton.UseVisualStyleBackColor = true;
            this.startButton.Click += new System.EventHandler(this.startButton_Click);
            // 
            // stopButton
            // 
            this.stopButton.AutoSizeMode = System.Windows.Forms.AutoSizeMode.GrowAndShrink;
            this.stopButton.Location = new System.Drawing.Point(141, 14);
            this.stopButton.Margin = new System.Windows.Forms.Padding(3, 4, 3, 4);
            this.stopButton.Name = "stopButton";
            this.stopButton.Size = new System.Drawing.Size(119, 40);
            this.stopButton.TabIndex = 6;
            this.stopButton.Text = "Stop";
            this.stopButton.UseVisualStyleBackColor = true;
            this.stopButton.Click += new System.EventHandler(this.stopButton_Click);
            // 
            // saveResults
            // 
            this.saveResults.Anchor = ((System.Windows.Forms.AnchorStyles)((System.Windows.Forms.AnchorStyles.Bottom | System.Windows.Forms.AnchorStyles.Right)));
            this.saveResults.Location = new System.Drawing.Point(1150, 459);
            this.saveResults.Margin = new System.Windows.Forms.Padding(3, 4, 3, 4);
            this.saveResults.Name = "saveResults";
            this.saveResults.Size = new System.Drawing.Size(110, 101);
            this.saveResults.TabIndex = 7;
            this.saveResults.Text = "Save results";
            this.saveResults.UseVisualStyleBackColor = true;
            this.saveResults.Click += new System.EventHandler(this.saveResults_Click);
            // 
            // EndRangeBox
            // 
            this.EndRangeBox.Location = new System.Drawing.Point(188, 80);
            this.EndRangeBox.Margin = new System.Windows.Forms.Padding(3, 4, 3, 4);
            this.EndRangeBox.Name = "EndRangeBox";
            this.EndRangeBox.Size = new System.Drawing.Size(142, 26);
            this.EndRangeBox.TabIndex = 11;
            this.EndRangeBox.Text = "255.255.255.255";
            this.EndRangeBox.Leave += new System.EventHandler(this.EndRangeBox_Leave);
            // 
            // resultList
            // 
            this.resultList.AllowUserToAddRows = false;
            this.resultList.AllowUserToOrderColumns = true;
            this.resultList.AllowUserToResizeRows = false;
            this.resultList.Anchor = ((System.Windows.Forms.AnchorStyles)((((System.Windows.Forms.AnchorStyles.Top | System.Windows.Forms.AnchorStyles.Bottom) 
            | System.Windows.Forms.AnchorStyles.Left) 
            | System.Windows.Forms.AnchorStyles.Right)));
            this.resultList.BackgroundColor = System.Drawing.SystemColors.ButtonHighlight;
            this.resultList.ColumnHeadersHeightSizeMode = System.Windows.Forms.DataGridViewColumnHeadersHeightSizeMode.AutoSize;
            this.resultList.Columns.AddRange(new System.Windows.Forms.DataGridViewColumn[] {
            this.IP,
            this.ping,
            this.MAC,
            this.vendor});
            this.resultList.Location = new System.Drawing.Point(14, 115);
            this.resultList.Margin = new System.Windows.Forms.Padding(3, 4, 3, 4);
            this.resultList.Name = "resultList";
            this.resultList.ReadOnly = true;
            this.resultList.RowHeadersWidth = 51;
            this.resultList.RowTemplate.Height = 24;
            this.resultList.RowTemplate.ReadOnly = true;
            this.resultList.SelectionMode = System.Windows.Forms.DataGridViewSelectionMode.CellSelect;
            this.resultList.ShowEditingIcon = false;
            this.resultList.Size = new System.Drawing.Size(1127, 441);
            this.resultList.TabIndex = 12;
            // 
            // IP
            // 
            this.IP.HeaderText = "IP";
            this.IP.MinimumWidth = 6;
            this.IP.Name = "IP";
            this.IP.ReadOnly = true;
            this.IP.SortMode = System.Windows.Forms.DataGridViewColumnSortMode.NotSortable;
            this.IP.Width = 160;
            // 
            // ping
            // 
            this.ping.HeaderText = "Ping, ms";
            this.ping.MinimumWidth = 6;
            this.ping.Name = "ping";
            this.ping.ReadOnly = true;
            this.ping.Width = 90;
            // 
            // MAC
            // 
            this.MAC.HeaderText = "MAC";
            this.MAC.MinimumWidth = 6;
            this.MAC.Name = "MAC";
            this.MAC.ReadOnly = true;
            this.MAC.Width = 190;
            // 
            // vendor
            // 
            this.vendor.HeaderText = "LAN Card Vendor";
            this.vendor.MinimumWidth = 6;
            this.vendor.Name = "vendor";
            this.vendor.ReadOnly = true;
            this.vendor.Width = 250;
            // 
            // progressBar1
            // 
            this.progressBar1.Anchor = ((System.Windows.Forms.AnchorStyles)(((System.Windows.Forms.AnchorStyles.Top | System.Windows.Forms.AnchorStyles.Left) 
            | System.Windows.Forms.AnchorStyles.Right)));
            this.progressBar1.Location = new System.Drawing.Point(404, 15);
            this.progressBar1.Margin = new System.Windows.Forms.Padding(3, 4, 3, 4);
            this.progressBar1.Name = "progressBar1";
            this.progressBar1.Size = new System.Drawing.Size(737, 39);
            this.progressBar1.TabIndex = 13;
            // 
            // IPInfoLabel
            // 
            this.IPInfoLabel.AutoSize = true;
            this.IPInfoLabel.Location = new System.Drawing.Point(338, 84);
            this.IPInfoLabel.Name = "IPInfoLabel";
            this.IPInfoLabel.Size = new System.Drawing.Size(85, 20);
            this.IPInfoLabel.TabIndex = 14;
            this.IPInfoLabel.Text = "Current IP:";
            // 
            // IPlabel
            // 
            this.IPlabel.AutoSize = true;
            this.IPlabel.Location = new System.Drawing.Point(429, 84);
            this.IPlabel.Name = "IPlabel";
            this.IPlabel.Size = new System.Drawing.Size(57, 20);
            this.IPlabel.TabIndex = 15;
            this.IPlabel.Text = "0.0.0.0";
            // 
            // mainWindow
            // 
            this.AutoScaleDimensions = new System.Drawing.SizeF(9F, 20F);
            this.AutoScaleMode = System.Windows.Forms.AutoScaleMode.Font;
            this.ClientSize = new System.Drawing.Size(1274, 571);
            this.Controls.Add(this.IPlabel);
            this.Controls.Add(this.IPInfoLabel);
            this.Controls.Add(this.progressBar1);
            this.Controls.Add(this.resultList);
            this.Controls.Add(this.EndRangeBox);
            this.Controls.Add(this.saveResults);
            this.Controls.Add(this.stopButton);
            this.Controls.Add(this.startButton);
            this.Controls.Add(this.label1);
            this.Controls.Add(this.iPseparator);
            this.Controls.Add(this.startRangeBox);
            this.Icon = ((System.Drawing.Icon)(resources.GetObject("$this.Icon")));
            this.Margin = new System.Windows.Forms.Padding(3, 4, 3, 4);
            this.MinimumSize = new System.Drawing.Size(1291, 616);
            this.Name = "mainWindow";
            this.Text = "IP Scanner";
            ((System.ComponentModel.ISupportInitialize)(this.resultList)).EndInit();
            this.ResumeLayout(false);
            this.PerformLayout();

        }

        #endregion
        private System.Windows.Forms.TextBox startRangeBox;
        private System.Windows.Forms.Label iPseparator;
        private System.Windows.Forms.Label label1;
        private System.Windows.Forms.Button startButton;
        private System.Windows.Forms.Button stopButton;
        private System.Windows.Forms.Button saveResults;
        private System.Windows.Forms.TextBox EndRangeBox;
        private System.Windows.Forms.DataGridView resultList;
        private System.Windows.Forms.DataGridViewTextBoxColumn IP;
        private System.Windows.Forms.DataGridViewTextBoxColumn ping;
        private System.Windows.Forms.DataGridViewTextBoxColumn MAC;
        private System.Windows.Forms.DataGridViewTextBoxColumn vendor;
        private System.Windows.Forms.ProgressBar progressBar1;
        private System.Windows.Forms.Label IPInfoLabel;
        private System.Windows.Forms.Label IPlabel;
    }
}

