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
        line = Regex.Replace(line, @"\b[A-Z]:[\\/]+Users[\\/]+[^\\/:*?""<>|\r\n]+(?=[\\/])", Profile, RegexOptions.IgnoreCase);
        // Wine and Proton: Z:\home\name, /home/name and /Users/name. These names hold no spaces.
        return Regex.Replace(line, @"(?:\b[A-Z]:|(?<![\w./\\-]))[\\/]+(?:(?:var[\\/]+)?home|Users)[\\/]+[^\\/:*?""<>|\s',;)\]]+", Profile, RegexOptions.IgnoreCase);
    }
}
