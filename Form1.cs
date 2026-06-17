using MacAddressVendorLookup;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace APP___IpScanner
{
    public partial class mainWindow : Form
    {
        // --- Constants ---
        private const int PingTimeoutMs = 1000;
        private const int ApiDelayMs = 1000;
        private const int WarningLatencyMs = 100;
        private const int CriticalLatencyMs = 500;

        // Regex is compiled once and reused across all calls
        private static readonly Regex MacRegex = new Regex(
            @"\S{2}-\S{2}-\S{2}-\S{2}-\S{2}-\S{2}",
            RegexOptions.Compiled);

        // Single HttpClient instance — avoids socket exhaustion
        private static readonly HttpClient _httpClient = new HttpClient();

        // --- Fields ---
        private string _myIp;
        private IPAddress _startIpRange = IPAddress.Parse("1.1.1.1");
        private IPAddress _endIpRange = IPAddress.Parse("255.255.255.255");

        // ARP table lines, populated once per scan
        private string[] _arpLines;

        // Vendor lookup — initialised once per scan
        private AddressMatcher _addressMatcher;

        private CancellationTokenSource _pingingCancellation = new CancellationTokenSource();

        // --- Enum ---
        public enum PingResult 
        { 
            Success, 
            Failure, 
            Cancelled 
        }

        public mainWindow()
        {
            InitializeComponent();
            InitializeForm();
            ClearArpCache();
        }

        // -------------------------------------------------------------------------
        // Initialisation
        // -------------------------------------------------------------------------

        private void InitializeForm()
        {
            // Dns.GetHostByName is obsolete; use GetHostEntry and filter IPv4 explicitly
            _myIp = Dns.GetHostEntry(Dns.GetHostName())
                       .AddressList
                       .FirstOrDefault(ip => ip.AddressFamily == AddressFamily.InterNetwork)
                       ?.ToString() ?? "127.0.0.1";

            string subnet = _myIp.Substring(0, _myIp.LastIndexOf('.'));
            startRangeBox.Text = $"{subnet}.1";
            EndRangeBox.Text = $"{subnet}.254";
            saveResults.Enabled = false;
        }

        // -------------------------------------------------------------------------
        // ARP helpers
        // -------------------------------------------------------------------------

        /// <summary>
        /// Clears the ARP cache before scanning so MAC results are fresh.
        /// Requires elevation (runas).
        /// </summary>
        private void ClearArpCache()
        {
            var psi = new ProcessStartInfo
            {
                WindowStyle = ProcessWindowStyle.Hidden,
                FileName = "netsh",
                Arguments = "interface ip delete arpcache",
                UseShellExecute = true,
                Verb = "runas",
            };

            using (var process = new Process { StartInfo = psi })
                process.Start();
        }

        /// <summary>
        /// Runs "arp -a" once and caches the output in <see cref="_arpLines"/>.
        /// Called a single time at the start of each scan instead of per-IP.
        /// </summary>
        private void RefreshArpTable()
        {
            var psi = new ProcessStartInfo
            {
                WindowStyle = ProcessWindowStyle.Hidden,
                CreateNoWindow = true,
                FileName = "arp.exe",
                Arguments = "-a",
                UseShellExecute = false,
                RedirectStandardOutput = true,
            };

            using (var process = new Process { StartInfo = psi })
            {
                process.Start();
                _arpLines = process.StandardOutput.ReadToEnd().Split('\r');
            }
        }

        /// <summary>
        /// Looks up the MAC address for <paramref name="ip"/> in the cached ARP table.
        /// Returns an empty string when the entry is not found.
        /// </summary>
        private string GetMacFromArpCache(IPAddress ip)
        {
            string line = _arpLines?.FirstOrDefault(l => l.Contains(ip.ToString()));
            if (line == null) return string.Empty;

            return MacRegex.Match(line).Value.ToUpper();
        }

        // -------------------------------------------------------------------------
        // Vendor lookup initialisation
        // -------------------------------------------------------------------------

        /// <summary>
        /// Initialises <see cref="_addressMatcher"/> from the embedded binary resource.
        /// Called once per scan so the file is not re-read for every successful ping.
        /// </summary>
        private async Task InitVendorLookupAsync()
        {
            var provider = new MacVendorBinaryReader();
            using (var stream = await ManufBinResource.GetStream())
                await provider.Init(stream);

            _addressMatcher = new AddressMatcher(provider);
        }

        // -------------------------------------------------------------------------
        // Range helpers
        // -------------------------------------------------------------------------

        private bool TryGetRangeAsUInt32(out uint start, out uint end)
        {
            var res = IPAddress.TryParse(startRangeBox.Text.Trim(), out _startIpRange);
            res &= IPAddress.TryParse(EndRangeBox.Text.Trim(), out _endIpRange);

            if(!res)
            {
                MessageBox.Show("One of the IP ranges is invalid.");
                start = 0;
                end = 0;    
                return false;
            }

            var startBytes = _startIpRange.GetAddressBytes();
            var endBytes = _endIpRange.GetAddressBytes();

            Array.Reverse(startBytes);
            Array.Reverse(endBytes);

            start = BitConverter.ToUInt32(startBytes, 0);
            end = BitConverter.ToUInt32(endBytes, 0);

            if (start > end)
            {
                MessageBox.Show("End range is less than start range!");
                startRangeBox.Text = string.Empty;
                return false;
            }

            return true;
        }

        private IEnumerable<IPAddress> EnumerateIPsInRange(uint start, uint end)
        {
            for (uint i = start; i <= end; i++)
            {
                var bytes = BitConverter.GetBytes(i);
                Array.Reverse(bytes);
                yield return new IPAddress(bytes);
            }
        }

        // -------------------------------------------------------------------------
        // Core ping logic
        // -------------------------------------------------------------------------

        private async Task<PingResult> PingAsync(IPAddress ip, CancellationToken ct)
        {
            if (ct.IsCancellationRequested) return PingResult.Cancelled;

            try
            {
                IPlabel.Text = ip.ToString();

                PingReply reply;
                using (var ping = new Ping())
                    reply = await ping.SendPingAsync(ip, PingTimeoutMs);

                progressBar1.Value++;

                if (ct.IsCancellationRequested) return PingResult.Cancelled;

                if (reply.Status != IPStatus.Success) return PingResult.Failure;

                // --- MAC address ---
                string mac = GetMacFromArpCache(ip);

                // --- Vendor (remote API) ---
                string vendor = string.Empty;
                if (!string.IsNullOrEmpty(mac))
                {
                    await Task.Delay(ApiDelayMs, ct);

                    if (ct.IsCancellationRequested) return PingResult.Cancelled;

                    string url = $"https://api.macvendors.com/{mac}";
                    var response = await _httpClient.SendAsync(
                        new HttpRequestMessage(HttpMethod.Get, url), ct);

                    string raw = await response.Content.ReadAsStringAsync();
                    vendor = raw.ToLower().Contains("not found") ? string.Empty : raw;
                }

                AddResultRow(ip, reply.RoundtripTime, mac, vendor);

                return PingResult.Success;
            }
            catch (OperationCanceledException)
            {
                return PingResult.Cancelled;
            }
            catch (Exception)
            {
                return PingResult.Failure;
            }
        }

        /// <summary>Appends one result row and applies latency-based colouring.</summary>
        private void AddResultRow(IPAddress ip, long rtt, string mac, string vendor)
        {
            int idx = resultList.Rows.Add();
            var row = resultList.Rows[idx];

            row.Cells[0].Value = ip;
            row.Cells[1].Value = rtt;
            row.Cells[2].Value = mac;
            row.Cells[3].Value = vendor;

            if (rtt > CriticalLatencyMs)
                row.DefaultCellStyle.BackColor = Color.Red;
            else if (rtt > WarningLatencyMs)
                row.DefaultCellStyle.BackColor = Color.Yellow;
        }

        // -------------------------------------------------------------------------
        // Event handlers
        // -------------------------------------------------------------------------
        void startRangeBox_Leave(object sender, EventArgs e)
        {
            if (!IPAddress.TryParse(startRangeBox.Text, out IPAddress ip)
                || ip.AddressFamily != AddressFamily.InterNetwork)
            {
                MessageBox.Show($"\"{startRangeBox.Text}\" is not a valid IPv4 address.");
                startRangeBox.Text = string.Empty;
                return;
            }

            _startIpRange = ip;
            startRangeBox.Text = ip.ToString();
        }

        void EndRangeBox_Leave(object sender, EventArgs e)
        {
            if (!IPAddress.TryParse(EndRangeBox.Text, out IPAddress ip)
                || ip.AddressFamily != AddressFamily.InterNetwork)
            {
                MessageBox.Show($"\"{EndRangeBox.Text}\" is not a valid IPv4 address.");
                EndRangeBox.Text = string.Empty;
                return;
            }

            _endIpRange = ip;
            EndRangeBox.Text = ip.ToString();
        }

        async void startButton_Click(object sender, EventArgs e)
        {
            // Reset UI
            saveResults.Enabled = false;
            progressBar1.Value = 0;
            resultList.Rows.Clear();
            resultList.Refresh();

            // Replace the previous token source
            _pingingCancellation.Dispose();
            _pingingCancellation = new CancellationTokenSource();
            var ct = _pingingCancellation.Token;

            if (!TryGetRangeAsUInt32(out uint start, out uint end)) return;

            progressBar1.Maximum = (int)(end - start);

            // Prepare shared resources once before the loop
            RefreshArpTable();
            await InitVendorLookupAsync();

            foreach (var ip in EnumerateIPsInRange(start, end))
            {
                // Skip own IP
                if (ip.ToString() == _myIp) continue;

                if (ct.IsCancellationRequested)
                {
                    progressBar1.Value = progressBar1.Maximum;
                    MessageBox.Show("Operation aborted at the user's request.");
                    break;
                }

                await PingAsync(ip, ct);
            }

            saveResults.Enabled = true;
            IPlabel.Text = "0.0.0.0";

            if (!ct.IsCancellationRequested) MessageBox.Show("Scan completed!");
        }

        private void stopButton_Click(object sender, EventArgs e)
        {
            _pingingCancellation.Cancel();
        }

        private void saveResults_Click(object sender, EventArgs e)
        {
            var dialog = new SaveFileDialog
            {
                FileName = $"{Guid.NewGuid()}.txt",
                Filter = "Log Files (*.txt)|*.txt",
                Title = "Save as..."
            };

            if (dialog.ShowDialog() != DialogResult.OK) return;

            using (var writer = new StreamWriter(dialog.FileName))
            {
                // Write header with consistent tab-separated columns
                var headers = Enumerable.Range(0, resultList.Columns.Count)
                                        .Select(i => resultList.Columns[i].HeaderText);
                writer.WriteLine(string.Join("\t", headers));
                writer.WriteLine();

                // Write data rows
                foreach (DataGridViewRow row in resultList.Rows)
                {
                    var values = Enumerable.Range(0, resultList.Columns.Count)
                                           .Select(j => row.Cells[j].Value?.ToString() ?? string.Empty);
                    writer.WriteLine(string.Join("\t", values));
                }
            }

            MessageBox.Show($"File saved successfully:\n{dialog.FileName}");
        }
    }
}