using System.Text.RegularExpressions;

namespace ChaosGate.Launcher;

public static class LogText
{
    private const string Profile = "%USERPROFILE%";

    /// <summary>Players send the log to others: the user folder, which holds the Windows user name, is replaced in every line.</summary>
    public static string HideUser(string line, string userFolder)
    {
        userFolder = userFolder.TrimEnd('\\', '/');
        if (userFolder.Length > 3)
            line = Regex.Replace(line, Regex.Escape(userFolder).Replace(@"\\", @"[\\/]+") + @"(?![^\\/:*?""<>|\s'.,;)\]])", Profile, RegexOptions.IgnoreCase);
        // Short names (C:\Users\LONGNA~1) and other accounts.
        return Regex.Replace(line, @"\b[A-Z]:[\\/]+Users[\\/]+[^\\/:*?""<>|\r\n]+(?=[\\/])", Profile, RegexOptions.IgnoreCase);
    }
}
