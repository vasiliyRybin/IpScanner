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
        // --- Ping (unchanged from the original, working values) ---
        private const int PingTimeoutMs = 1000;

        // --- Vendor API ---
        private const int ApiDelayMs = 1000;          // macvendors.com: 1 request/second without an API key
        private const int ApiTimeoutSec = 5;

        // --- ARP ---
        private const int ArpRefreshIntervalMs = 1000;

        // --- Result colouring ---
        private const int WarningLatencyMs = 100;
        private const int CriticalLatencyMs = 500;

        // --- Column indices of resultList ---
        private const int ColIp = 0;
        private const int ColRtt = 1;
        private const int ColMac = 2;
        private const int ColVendor = 3;

        // Regex is compiled once and reused across all calls.
        // Hex-only pattern: "\S{2}-\S{2}-..." also matched junk lines from arp output.
        private static readonly Regex MacRegex = new Regex(
            @"\b[0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5}\b",
            RegexOptions.Compiled);

        // Single HttpClient instance - avoids socket exhaustion.
        // UseProxy = false removes the WPAD proxy auto-detection delay on the first request.
        // NOTE: if this machine sits behind a corporate proxy, remove the handler
        //       and use "new HttpClient { Timeout = ... }" instead.
        private static readonly HttpClient _httpClient =
            new HttpClient(new HttpClientHandler { UseProxy = false, Proxy = null })
            {
                Timeout = TimeSpan.FromSeconds(ApiTimeoutSec)
            };

        // --- Fields ---
        private string _myIp;
        private IPAddress _startIpRange = IPAddress.Parse("1.1.1.1");
        private IPAddress _endIpRange = IPAddress.Parse("255.255.255.255");

        // ARP table lines
        private string[] _arpLines;
        private DateTime _lastArpRefreshUtc = DateTime.MinValue;

        // Offline vendor lookup (Wireshark "manuf" database), initialised once per process
        private AddressMatcher _addressMatcher;

        // Cache keyed by the FULL MAC, not by the 24-bit OUI:
        // the Wireshark database also contains 28/36-bit prefixes (MA-M / MA-S),
        // where the first three bytes are identical but the vendor differs.
        private readonly Dictionary<string, string> _vendorCache =
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        // Throttling state for the remote API
        private DateTime _lastApiCallUtc = DateTime.MinValue;
        private bool _apiFallbackEnabled = true;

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
            _myIp = ResolveLocalIPv4();

            string subnet = _myIp.Substring(0, _myIp.LastIndexOf('.'));
            startRangeBox.Text = $"{subnet}.1";
            EndRangeBox.Text = $"{subnet}.254";

            // Keep the backing fields in sync with the text shown to the user
            _startIpRange = IPAddress.Parse(startRangeBox.Text);
            _endIpRange = IPAddress.Parse(EndRangeBox.Text);
            saveResults.Enabled = false;
        }

        /// <summary>
        /// Dns.GetHostByName is obsolete; use GetHostEntry and filter IPv4 explicitly.
        /// Re-read before every scan: reconnecting to a hotspot changes the address.
        /// </summary>
        private static string ResolveLocalIPv4()
        {
            try
            {
                return Dns.GetHostEntry(Dns.GetHostName())
                          .AddressList
                          .FirstOrDefault(ip => ip.AddressFamily == AddressFamily.InterNetwork)
                          ?.ToString() ?? "127.0.0.1";
            }
            catch (Exception ex)
            {
                Debug.WriteLine("ResolveLocalIPv4 failed: " + ex);
                return "127.0.0.1";
            }
        }

        // -------------------------------------------------------------------------
        // ARP helpers
        // -------------------------------------------------------------------------

        /// <summary>
        /// Clears the ARP cache before scanning so MAC results are fresh.
        /// Requires elevation (runas). Fire and forget - waiting here would block the UI
        /// for the whole UAC prompt.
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

            try
            {
                using (var process = new Process { StartInfo = psi })
                    process.Start();
            }
            catch (Exception ex)
            {
                // User cancelled the UAC prompt, or netsh is unavailable.
                // Not fatal: the scan still works, MACs are taken from the existing cache.
                Debug.WriteLine("ClearArpCache failed: " + ex);
            }
        }

        /// <summary>Runs "arp -a" and caches the output in <see cref="_arpLines"/>.</summary>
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

            try
            {
                using (var process = new Process { StartInfo = psi })
                {
                    process.Start();
                    _arpLines = process.StandardOutput.ReadToEnd().Split('\r');
                }
            }
            catch (Exception ex)
            {
                Debug.WriteLine("RefreshArpTable failed: " + ex);
                _arpLines = new string[0];
            }
            finally
            {
                _lastArpRefreshUtc = DateTime.UtcNow;
            }
        }

        /// <summary>
        /// Looks up the MAC address for <paramref name="ip"/> in the cached ARP table.
        /// On a miss the table is re-read, because the ARP entry is usually created
        /// by the ping that was just sent - i.e. after the table was last read.
        /// Returns an empty string when the entry is still not found.
        /// </summary>
        private string GetMacFromArpCache(IPAddress ip)
        {
            string mac = FindMacInArpLines(ip);
            if (!string.IsNullOrEmpty(mac)) return mac;

            // The ARP entry is created by the ping that was just sent,
            // so after a miss the table is always re-read once.
            RefreshArpTable();
            return FindMacInArpLines(ip);
        }
        private string FindMacInArpLines(IPAddress ip)
        {
            string target = ip.ToString();
            string line = _arpLines?.FirstOrDefault(l =>
            {
                var parts = l.Split((char[])null, StringSplitOptions.RemoveEmptyEntries);
                return parts.Length >= 2 && parts[0] == target;
            });

            if (line == null) return string.Empty;

            return MacRegex.Match(line).Value.ToUpperInvariant();
        }

        // -------------------------------------------------------------------------
        // Vendor lookup - offline database first, remote API only as a fallback
        // -------------------------------------------------------------------------

        /// <summary>
        /// Initialises <see cref="_addressMatcher"/> from the embedded binary resource.
        /// Runs only once per process - the database is ~565 KB compressed.
        /// </summary>
        private async Task InitVendorLookupAsync()
        {
            if (_addressMatcher != null) return;

            try
            {
                var provider = new MacVendorBinaryReader();
                using (var stream = await ManufBinResource.GetStream())
                    await provider.Init(stream);

                _addressMatcher = new AddressMatcher(provider);
            }
            catch (Exception ex)
            {
                _addressMatcher = null;
                Debug.WriteLine("Offline OUI database could not be loaded: " + ex);
                MessageBox.Show(
                    "The offline vendor database could not be loaded.\n" +
                    "Only the remote API will be used (1 request/second, 1000 requests/day).");
            }
        }

        /// <summary>
        /// Resolves the vendor for a MAC address:
        /// 1) offline Wireshark database (instant, no network),
        /// 2) https://api.macvendors.com only if the offline lookup found nothing.
        /// Never throws except on genuine user cancellation - a failed vendor lookup
        /// must never cost us the discovered host.
        /// </summary>
        private async Task<string> ResolveVendorAsync(string mac, CancellationToken ct)
        {
            if (string.IsNullOrEmpty(mac)) return string.Empty;

            if (_vendorCache.TryGetValue(mac, out string cached))
                return cached;

            string vendor = LookupVendorLocally(mac);

            // A locally administered address (bit 0x02 of the first octet) is randomised
            // and belongs to no vendor. Asking any database about it is pointless.
            if (string.IsNullOrEmpty(vendor) && !IsLocallyAdministered(mac))
                vendor = await LookupVendorViaApiAsync(mac, ct);

            _vendorCache[mac] = vendor;
            return vendor;
        }

        /// <summary>
        /// IEEE 802: bit 0x02 of the first octet marks a locally administered
        /// (randomised) address, e.g. 5E-13-CC-F3-37-64 from an iOS hotspot.
        /// </summary>
        private static bool IsLocallyAdministered(string mac)
        {
            if (!TryParsePhysicalAddress(mac, out PhysicalAddress address)) return false;

            byte[] bytes = address.GetAddressBytes();
            return bytes.Length > 0 && (bytes[0] & 0x02) != 0;
        }

        private static string DescribeVendor(string mac, string vendor)
        {
            if (string.IsNullOrEmpty(mac)) return "N/A";
            if (!string.IsNullOrEmpty(vendor)) return vendor;
            return IsLocallyAdministered(mac) ? "Randomized MAC" : "Unknown";
        }

        /// <summary>Offline lookup. Returns an empty string when nothing matches.</summary>
        private string LookupVendorLocally(string mac)
        {
            if (_addressMatcher == null) return string.Empty;

            if (!TryParsePhysicalAddress(mac, out PhysicalAddress address))
                return string.Empty;

            // FindInfo returns null when there is no match
            return _addressMatcher.FindInfo(address)?.Organization ?? string.Empty;
        }

        /// <summary>
        /// PhysicalAddress.TryParse only exists from .NET 6 onwards,
        /// so on .NET Framework the FormatException has to be caught.
        /// </summary>
        private static bool TryParsePhysicalAddress(string mac, out PhysicalAddress address)
        {
            address = null;

            try
            {
                address = PhysicalAddress.Parse(mac.ToUpperInvariant());
                return true;
            }
            catch (FormatException)
            {
                return false;
            }
        }

        /// <summary>
        /// Remote fallback. Documented behaviour of api.macvendors.com:
        /// HTTP 404 means "vendor not found", HTTP 429 means the rate limit was hit.
        /// </summary>
        private async Task<string> LookupVendorViaApiAsync(string mac, CancellationToken ct)
        {
            if (!_apiFallbackEnabled) return string.Empty;

            try
            {
                await ThrottleApiAsync(ct);

                string url = $"https://api.macvendors.com/{mac}";

                using (var request = new HttpRequestMessage(HttpMethod.Get, url))
                using (var response = await _httpClient.SendAsync(request, ct))
                {
                    if (response.StatusCode == HttpStatusCode.NotFound)
                        return string.Empty;

                    if ((int)response.StatusCode == 429)
                    {
                        // Rate limit reached - stop hammering the API for the rest of the scan
                        _apiFallbackEnabled = false;
                        Debug.WriteLine("macvendors.com rate limit reached; API fallback disabled.");
                        return string.Empty;
                    }

                    if (!response.IsSuccessStatusCode)
                        return string.Empty;

                    return (await response.Content.ReadAsStringAsync()).Trim();
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                // Genuine cancellation by the user - let it propagate
                throw;
            }
            catch (OperationCanceledException)
            {
                // HttpClient signals its own Timeout with TaskCanceledException, which
                // derives from OperationCanceledException. Treating that as a user
                // cancellation used to abort PingAsync and silently drop the host.
                _apiFallbackEnabled = false;
                Debug.WriteLine($"macvendors.com timed out after {ApiTimeoutSec}s; API fallback disabled for this scan.");
                return string.Empty;
            }
            catch (Exception ex)
            {
                Debug.WriteLine("macvendors.com request failed: " + ex);
                return string.Empty;
            }
        }

        /// <summary>
        /// Waits only as long as needed to honour the 1 request/second limit,
        /// instead of sleeping a fixed second before every single request.
        /// </summary>
        private async Task ThrottleApiAsync(CancellationToken ct)
        {
            TimeSpan wait = TimeSpan.FromMilliseconds(ApiDelayMs) - (DateTime.UtcNow - _lastApiCallUtc);

            if (wait > TimeSpan.Zero)
                await Task.Delay(wait, ct);

            _lastApiCallUtc = DateTime.UtcNow;
        }

        // -------------------------------------------------------------------------
        // Range helpers
        // -------------------------------------------------------------------------

        /// <summary>
        /// Reads both range textboxes right before the scan.
        /// Relying on the Leave events alone was unsafe: InitializeForm fills the
        /// textboxes but never assigns the backing fields, so a box the user never
        /// focused kept its default value (255.255.255.255).
        /// </summary>
        private bool TryReadRangeFromInputs()
        {
            if (!IPAddress.TryParse(startRangeBox.Text, out IPAddress startIp)
                || startIp.AddressFamily != AddressFamily.InterNetwork)
            {
                MessageBox.Show($"\"{startRangeBox.Text}\" is not a valid IPv4 address.");
                return false;
            }

            if (!IPAddress.TryParse(EndRangeBox.Text, out IPAddress endIp)
                || endIp.AddressFamily != AddressFamily.InterNetwork)
            {
                MessageBox.Show($"\"{EndRangeBox.Text}\" is not a valid IPv4 address.");
                return false;
            }

            _startIpRange = startIp;
            _endIpRange = endIp;
            return true;
        }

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

                if (ct.IsCancellationRequested) return PingResult.Cancelled;

                if (reply.Status != IPStatus.Success)
                {
                    Debug.WriteLine($"{ip}: {reply.Status}");
                    return PingResult.Failure;
                }

                string mac = GetMacFromArpCache(ip);

                // The row is added BEFORE the vendor lookup. Anything that goes wrong
                // while resolving the vendor must not cost us the discovered host.
                int rowIndex = AddResultRow(ip, reply.RoundtripTime, mac);

                string vendor = await ResolveVendorAsync(mac, ct);

                if (rowIndex < resultList.Rows.Count) resultList.Rows[rowIndex].Cells[ColVendor].Value = DescribeVendor(mac, vendor);

                return PingResult.Success;
            }
            catch (OperationCanceledException)
            {
                return PingResult.Cancelled;
            }
            catch (Exception ex)
            {
                Debug.WriteLine($"Ping {ip} failed: {ex}");
                return PingResult.Failure;
            }
        }

        /// <summary>Increments the progress bar without exceeding its maximum.</summary>
        private void AdvanceProgress()
        {
            if (progressBar1.Value < progressBar1.Maximum)
                progressBar1.Value++;
        }

        /// <summary>
        /// Appends one result row, applies latency-based colouring and returns its index
        /// so the vendor cell can be filled in afterwards.
        /// </summary>
        private int AddResultRow(IPAddress ip, long rtt, string mac)
        {
            int idx = resultList.Rows.Add();
            var row = resultList.Rows[idx];

            row.Cells[ColIp].Value = ip;
            row.Cells[ColRtt].Value = rtt;
            row.Cells[ColMac].Value = string.IsNullOrEmpty(mac) ? "N/A" : mac;
            row.Cells[ColVendor].Value = string.Empty;

            if (rtt > CriticalLatencyMs)
                row.DefaultCellStyle.BackColor = Color.Red;
            else if (rtt > WarningLatencyMs)
                row.DefaultCellStyle.BackColor = Color.Yellow;

            return idx;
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
            // Guard against re-entrancy: the button must not start a second scan
            startButton.Enabled = false;

            try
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

                if (!TryReadRangeFromInputs()) return;
                if (!TryGetRangeAsUInt32(out uint start, out uint end)) return;

                long total = (long)end - start + 1;
                if (total > int.MaxValue)
                {
                    MessageBox.Show("The selected range is too large.");
                    return;
                }

                progressBar1.Maximum = (int)total;
                Debug.WriteLine($"scan range {_startIpRange}..{_endIpRange}, addresses = {total}, progressBar1.Maximum = {progressBar1.Maximum}");

                // Prepare shared resources once before the loop
                _myIp = ResolveLocalIPv4();          // the address changes on reconnect
                RefreshArpTable();
                _apiFallbackEnabled = true;          // reset the fallback flag for a new scan
                await InitVendorLookupAsync();       // offline OUI database

                foreach (var ip in EnumerateIPsInRange(start, end))
                {
                    // Skip own IP
                    if (ip.ToString() == _myIp)
                    {
                        AdvanceProgress();
                        continue;
                    }

                    if (ct.IsCancellationRequested)
                    {
                        progressBar1.Value = progressBar1.Maximum;
                        MessageBox.Show("Operation aborted at the user's request.");
                        break;
                    }

                    await PingAsync(ip, ct);

                    // Advanced here, not inside PingAsync: this way it runs exactly once
                    // per address regardless of which path PingAsync took.
                    AdvanceProgress();
                }

                saveResults.Enabled = true;
                IPlabel.Text = "0.0.0.0";

                if (!ct.IsCancellationRequested)
                    MessageBox.Show("Scan completed!");
            }
            finally
            {
                startButton.Enabled = true;
            }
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