using System.Net.NetworkInformation;
using System.Threading;
using System.Threading.Tasks;

namespace APP___IpScanner.Utilities
{
    //https://stackoverflow.com/questions/22078510/how-can-i-make-many-pings-asynchronously-at-the-same-time
    public static class PingUtilities
    {
        public static Task<PingReply> PingAsync(string address)
        {
            var tcs = new TaskCompletionSource<PingReply>();

            AutoResetEvent are = new AutoResetEvent(false);

            Ping ping = new Ping();

            ping.PingCompleted += (o, e) => tcs.SetResult(e.Reply);

            ping.SendAsync(address, new object());

            return tcs.Task;
        }
    }
}
