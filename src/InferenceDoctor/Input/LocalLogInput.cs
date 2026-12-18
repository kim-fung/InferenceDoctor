using System.Text;

namespace InferenceDoctor;

internal enum InputStatus { Ready, Empty, Malformed, TooLarge, Missing, Denied, Busy, UnsafePath, Changed, Unavailable, Cancelled }
internal readonly record struct DiagnosticInput(InputStatus Status, string[]? Records = null);
internal readonly record struct LocalFileIdentity(ulong Volume, ulong IdLow, ulong IdHigh, long Length, long Write, long Change);

internal interface ILocalFile
{
    InputStatus TryOpen(string path, CancellationToken token, out ILocalLogHandle? handle);
}

internal interface ILocalLogHandle : IDisposable
{
    Stream Content { get; }
    bool TryGetIdentity(out LocalFileIdentity identity);
}

internal static class LocalLogInput
{
    internal const int MaxBytes = 16 * 1024 * 1024;
    internal const int MaxRecordBytes = 16 * 1024;
    internal const int MaxRecords = 65_536;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    internal static DiagnosticInput Read(string path, ILocalFile opener, CancellationToken token)
    {
        if (!TryResolve(path, out var localPath))
            return new(InputStatus.UnsafePath);
        try
        {
            token.ThrowIfCancellationRequested();
            var status = opener.TryOpen(localPath, token, out var handle);
            using (handle)
            {
                if (status != InputStatus.Ready || handle is null)
                    return new(status == InputStatus.Ready ? InputStatus.Unavailable : status);
                if (!handle.TryGetIdentity(out var before) || before.Length < 0)
                    return new(InputStatus.Unavailable);
                if (before.Length > MaxBytes)
                    return new(InputStatus.TooLarge);
                using var data = new MemoryStream((int)before.Length);
                var buffer = new byte[8192];
                while (data.Length <= MaxBytes)
                {
                    token.ThrowIfCancellationRequested();
                    var read = handle.Content.Read(buffer.AsSpan(0, Math.Min(buffer.Length, MaxBytes + 1 - (int)data.Length)));
                    if (read == 0)
                        break;
                    data.Write(buffer.AsSpan(0, read));
                }
                token.ThrowIfCancellationRequested();
                if (data.Length > MaxBytes)
                    return new(InputStatus.TooLarge);
                if (!handle.TryGetIdentity(out var after) || before != after || after.Length != data.Length)
                    return new(InputStatus.Changed);
                return Decode(data.GetBuffer().AsSpan(0, (int)data.Length), token);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { return new(InputStatus.Cancelled); }
        catch (UnauthorizedAccessException) { return new(InputStatus.Denied); }
        catch (IOException) { return new(InputStatus.Unavailable); }
    }

    private static DiagnosticInput Decode(ReadOnlySpan<byte> bytes, CancellationToken token)
    {
        if (bytes.StartsWith("\uFEFF"u8))
            bytes = bytes[3..];
        List<string> records = [];
        try
        {
            while (!bytes.IsEmpty)
            {
                token.ThrowIfCancellationRequested();
                var end = bytes.IndexOf((byte)'\n');
                if (end < 0)
                    return new(bytes.Length > MaxRecordBytes ? InputStatus.TooLarge : InputStatus.Malformed);
                var line = bytes[..end];
                if (line.EndsWith("\r"u8))
                    line = line[..^1];
                if (line.Length > MaxRecordBytes || records.Count == MaxRecords)
                    return new(InputStatus.TooLarge);
                if (line.Contains((byte)0) || line.Contains((byte)'\r'))
                    return new(InputStatus.Malformed);
                records.Add(StrictUtf8.GetString(line));
                bytes = bytes[(end + 1)..];
            }
        }
        catch (DecoderFallbackException) { return new(InputStatus.Malformed); }
        token.ThrowIfCancellationRequested();
        return records.All(string.IsNullOrWhiteSpace) ? new(InputStatus.Empty) : new(InputStatus.Ready, [.. records]);
    }

    internal static bool TryResolve(string path, out string localPath)
    {
        localPath = "";
        var normalized = path.Replace('/', '\\');
        if (normalized.Length is 0 or > 32760 || normalized[0] == '\\')
            return false;
        if (normalized.Length < 2 || normalized[1] != ':')
        {
            if (!ValidComponents(normalized))
                return false;
            normalized = Environment.CurrentDirectory.TrimEnd('\\') + '\\' + normalized;
        }
        if (normalized.Length is < 4 or > 32760 || !char.IsAsciiLetter(normalized[0]) ||
            normalized[1] != ':' || normalized[2] != '\\' || !ValidComponents(normalized[3..]))
            return false;
        localPath = normalized;
        return true;
    }

    private static bool ValidComponents(string suffix)
    {
        foreach (var component in suffix.Split('\\'))
        {
            if (component.Length is 0 or > 255 || component[^1] is ' ' or '.' ||
                component.Any(c => char.IsControl(c) || c is ':' or '*' or '?' or '<' or '>' or '"' or '|'))
                return false;
            var baseName = component.Split('.', 2)[0].TrimEnd(' ').ToUpperInvariant();
            if (baseName is "CON" or "PRN" or "AUX" or "NUL" or "CONIN$" or "CONOUT$" ||
                (baseName.Length == 4 && (baseName.StartsWith("COM", StringComparison.Ordinal) ||
                    baseName.StartsWith("LPT", StringComparison.Ordinal)) &&
                    (char.IsAsciiDigit(baseName[3]) || baseName[3] is '\u00B9' or '\u00B2' or '\u00B3')))
                return false;
        }
        return true;
    }
}
