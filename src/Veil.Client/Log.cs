namespace Veil.Client;

internal sealed class Log
{
    private static readonly object Gate = new();
    private readonly LogLevel _level;
    private readonly string _prefix;

    public Log(LogLevel level, string? prefix = null)
    {
        _level = level;
        _prefix = string.IsNullOrEmpty(prefix) ? "" : $"[{prefix}] ";
    }

    public void Error(string msg) => Write(LogLevel.Error, "ERR ", msg);
    public void Warn(string msg) => Write(LogLevel.Warn, "WARN", msg);
    public void Info(string msg) => Write(LogLevel.Info, "INFO", msg);
    public void Debug(string msg) => Write(LogLevel.Debug, "DBG ", msg);

    private void Write(LogLevel level, string tag, string msg)
    {
        if (level > _level) return;
        lock (Gate)
        {
            var color = !Console.IsErrorRedirected;
            var prev = Console.ForegroundColor;
            if (color)
            {
                Console.ForegroundColor = level switch
                {
                    LogLevel.Error => ConsoleColor.Red,
                    LogLevel.Warn => ConsoleColor.Yellow,
                    LogLevel.Debug => ConsoleColor.DarkGray,
                    _ => ConsoleColor.Cyan
                };
            }
            Console.Error.WriteLine($"{DateTimeOffset.Now:HH:mm:ss.fff} {tag} {_prefix}{msg}");
            if (color)
                Console.ForegroundColor = prev;
        }
    }
}
