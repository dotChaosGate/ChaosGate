using System.Text.Json;

namespace ChaosGate.Launcher;

public sealed class LauncherSettings
{
    // Set when launcher.json exists but could not be read; saving then would replace it with defaults.
    [System.Text.Json.Serialization.JsonIgnore]
    public bool Unreadable { get; private set; }

    public const string UnreadableText = "Settings could not be read. Changes are not saved this time.";

    public string InstallRoot { get; set; } = "";
    public bool OverlayEnabled { get; set; } = true;
    public bool CloseAfterLaunch { get; set; }
    public bool AutoLogin { get; set; } = true;
    public bool NoticeSeen { get; set; }
    public bool UpdateCheck { get; set; } = true;
    public bool UpdateBeta { get; set; }
    public int? WindowX { get; set; }
    public int? WindowY { get; set; }

    public static string AppDir => AppContext.BaseDirectory;
    public static string HomeDir { get; } = HomeFor(AppDir, Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ChaosGate"), out _homeMoved);
    private static readonly bool _homeMoved;

    /// <summary>The first start that uses the user folder because the data folder next to the exe is read-only.</summary>
    public static bool HomeMoved => _homeMoved;
    public static string OverlayDir => Path.Combine(AppDir, "overlay");
    public static string LogDir => Path.Combine(HomeDir, "logs");
    private static string FilePath => Path.Combine(HomeDir, "launcher.json");

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    /// <summary>Portable unless the folder is read-only, e.g. under Program Files.</summary>
    public static string HomeFor(string appDir, string userDir, out bool moved)
    {
        moved = false;
        var portable = Path.Combine(appDir, "data");
        if (!Directory.Exists(portable))
            return AppUpdater.CanWrite(appDir) ? portable : userDir;
        // In the game's folder "data" is the game's own; ChaosGate stops there and writes nothing.
        if (InstallLocator.IsGameFolder(appDir) || !WriteRefused(portable))
            return portable;
        try
        {
            moved = !File.Exists(Path.Combine(userDir, "launcher.json"));
            if (moved)
            {
                Directory.CreateDirectory(userDir);
                foreach (var name in new[] { "overlay.ini", "launcher.json" })
                    if (File.Exists(Path.Combine(portable, name)))
                        File.Copy(Path.Combine(portable, name), Path.Combine(userDir, name), overwrite: true);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
        return userDir;
    }

    // Only a refusal counts: a full disk or a busy scanner must not send the settings to another folder.
    private static bool WriteRefused(string dir)
    {
        const int writeProtected = unchecked((int)0x80070013);
        for (var attempt = 0; attempt < 3; attempt++)
        {
            try
            {
                using var f = new FileStream(Path.Combine(dir, ".write-test-" + Guid.NewGuid().ToString("N")[..8]), FileMode.CreateNew, FileAccess.Write,
                    FileShare.Read | FileShare.Delete, 1, FileOptions.DeleteOnClose);
                return false;
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException || ex.HResult == writeProtected)
            {
                Thread.Sleep(50);
            }
            catch (IOException)
            {
                return false;
            }
        }
        return true;
    }

    public static LauncherSettings Load()
    {
        try
        {
            if (File.Exists(FilePath))
                return JsonSerializer.Deserialize<LauncherSettings>(ReadWithRetry(FilePath)) ?? new LauncherSettings();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Program.Log("launcher.json could not be read, settings will not be saved this session: " + ex.Message);
            return new LauncherSettings { Unreadable = true };
        }
        catch (Exception ex)
        {
            // Kept so the next save does not lose the old install path and options.
            Program.Log("launcher.json unreadable, using defaults: " + ex.Message);
            try { File.Copy(FilePath, FilePath + ".bad", true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
        return new LauncherSettings();
    }

    // A virus scanner or a cloud sync can hold the file for a moment; waits up to a second.
    private static string ReadWithRetry(string path)
    {
        for (var tries = 10; ; tries--)
            try
            {
                return File.ReadAllText(path);
            }
            catch (Exception ex) when (tries > 0 && ex is (IOException or UnauthorizedAccessException))
            {
                Thread.Sleep(100);
            }
    }

    public void Save()
    {
        if (Unreadable)
            return;
        Directory.CreateDirectory(HomeDir);
        var tmp = FilePath + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(this, JsonOptions));
        File.Move(tmp, FilePath, overwrite: true);
    }
}
