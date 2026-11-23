## Planned improvements
- Parallel scanning (Task.WhenAll with SemaphoreSlim) instead of pinging addresses one by one
- Remove duplicate range parsing in TryGetRangeAsUInt32
- Keep the user's input when the range is invalid instead of clearing the start field
- Clear the ARP cache before each scan instead of on start-up (one UAC prompt per scan, not per launch)