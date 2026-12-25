using System.Buffers.Binary;
using System.Text;
using Upuaut.Core.Diagnostics;
using Upuaut.Core.Models;
using Upuaut.CrashForensics;
using Upuaut.Weigher.Services;

namespace Upuaut.Tests;

public sealed class Phase4FoundationTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "upuaut-p4-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        try { if (Directory.Exists(_tempDir)) Directory.Delete(_tempDir, recursive: true); }
        catch { }
    }

    // --- SQLite + FTS5 Case Repository ---

    [Fact]
    public void SqliteCaseRepository_saves_searches_fts5_loads_and_deletes_cases()
    {
        var dbPath = Path.Combine(_tempDir, "cases.db");
        var repo = new SqliteCaseRepository(dbPath);

        var log1 = new LogRecord
        {
            RecordId = 101,
            EventId = 4688,
            Channel = "Security",
            ProviderName = "Microsoft-Windows-Security-Auditing",
            Level = LogSeverityLevel.Warning,
            Timestamp = new DateTime(2026, 12, 25, 10, 0, 0, DateTimeKind.Utc),
            Message = "Suspicious powershell.exe execution targeting beacon.example.org"
        };
        var case1 = new TriageCase(
            savedAt: DateTimeOffset.UtcNow,
            caseTitle: "Beacon PowerShell Triage",
            timeWindow: LogTimeRange.Last24Hours,
            channel: "Both",
            customStartTime: null,
            customEndTime: null,
            reviewedPackets: 42,
            items: [new TriageItem(log1, null, null, 0, 0)],
            notes: new Dictionary<string, string> { ["Security:101:4688"] = "Verified outbound TLS spike." });

        var log2 = new LogRecord
        {
            RecordId = 202,
            EventId = 1000,
            Channel = "Application",
            ProviderName = "Application Error",
            Level = LogSeverityLevel.Error,
            Timestamp = new DateTime(2026, 12, 25, 9, 0, 0, DateTimeKind.Utc),
            Message = "Faulting module ntdll.dll exception 0xC0000374"
        };
        var case2 = new TriageCase(
            savedAt: DateTimeOffset.UtcNow.AddMinutes(-10),
            caseTitle: "Heap Corruption Crash",
            timeWindow: LogTimeRange.LastHour,
            channel: "Application",
            customStartTime: null,
            customEndTime: null,
            reviewedPackets: 10,
            items: [new TriageItem(log2, null, null, 0, 0)],
            notes: new Dictionary<string, string>());

        var id1 = repo.SaveCase(case1);
        var id2 = repo.SaveCase(case2);

        // Unfiltered list returns newest first.
        var all = repo.ListCases();
        Assert.Equal(2, all.Count);
        Assert.Equal(id1, all[0].Id);
        Assert.Equal(id2, all[1].Id);

        // FTS5 searches event message, note, and title.
        var byEvent = repo.ListCases("powershell");
        Assert.Single(byEvent);
        Assert.Equal(id1, byEvent[0].Id);

        var byNote = repo.ListCases("TLS spike");
        Assert.Single(byNote);
        Assert.Equal(id1, byNote[0].Id);

        var byCode = repo.ListCases("0xC0000374");
        Assert.Single(byCode);
        Assert.Equal(id2, byCode[0].Id);

        // Malformed punctuation/quotes never throw MATCH syntax errors.
        var weird = repo.ListCases("\"unclosed' OR (MATCH)*");
        Assert.Empty(weird);

        // Full reload preserves items and notes.
        var loaded = repo.LoadCase(id1);
        Assert.NotNull(loaded);
        Assert.Equal("Beacon PowerShell Triage", loaded.CaseTitle);
        Assert.Single(loaded.Items);
        Assert.Equal("Verified outbound TLS spike.", loaded.Notes["Security:101:4688"]);

        // Delete removes from both table and FTS5 index.
        repo.DeleteCase(id1);
        Assert.Null(repo.LoadCase(id1));
        Assert.Empty(repo.ListCases("powershell"));
        Assert.Single(repo.ListCases());
    }

    // --- Offline MMDB GeoIP API ---

    [Fact]
    public void GeoIpLookup_exposes_database_status_and_handles_missing_files_safely()
    {
        GeoIpLookup.UnloadDatabases();
        var status = GeoIpLookup.GetDatabaseStatus();
        Assert.False(status.HasAnyDatabase);
        Assert.False(string.IsNullOrWhiteSpace(status.DefaultDirectory));

        Assert.Throws<FileNotFoundException>(() => GeoIpLookup.LoadCityDatabase(Path.Combine(_tempDir, "missing.mmdb")));
        Assert.Throws<FileNotFoundException>(() => GeoIpLookup.LoadAsnDatabase(Path.Combine(_tempDir, "missing-asn.mmdb")));

        // Empty directory returns 0 loaded and embedded CIDR still resolves cleanly.
        Directory.CreateDirectory(_tempDir);
        Assert.Equal(0, GeoIpLookup.LoadFromDirectory(_tempDir));
        Assert.Equal("AS13335", GeoIpLookup.Resolve("1.1.1.1").Asn);
        Assert.True(GeoIpLookup.Resolve("192.168.1.5").IsPrivateOrLocal);
    }

    // --- Native Minidump VS_FIXEDFILEINFO & CodeView RSDS PDB Extraction ---

    [Fact]
    public void MinidumpReader_extracts_module_version_rsds_pdb_and_faulting_module()
    {
        var pdbGuid = new Guid("11223344-5566-7788-99aa-bbccddeeff00");
        const uint pdbAge = 3;
        const string moduleName = @"C:\App\engine.dll";
        const string pdbPath = @"D:\build\engine.pdb";

        var bytes = BuildSyntheticMinidumpWithRsds(moduleName, pdbPath, pdbGuid, pdbAge);
        using var ms = new MemoryStream(bytes);
        var metadata = WindowsMinidumpReader.Read(ms);

        Assert.NotNull(metadata.Exception);
        Assert.Single(metadata.Modules);

        var mod = metadata.Modules[0];
        Assert.Equal(moduleName, mod.Name);
        Assert.Equal("2.4.19.8", mod.FileVersion);
        Assert.Equal(pdbPath, mod.PdbName);
        Assert.Equal($"{pdbGuid:N}{pdbAge:x}", mod.PdbSignature);
        Assert.Equal($"engine.pdb/{pdbGuid:N}{pdbAge:x}/engine.pdb", mod.SymbolServerKey);
        Assert.True(mod.IsFaultingModule);
    }

    private static byte[] BuildSyntheticMinidumpWithRsds(string moduleName, string pdbPath, Guid pdbGuid, uint pdbAge)
    {
        // Layout:
        //   0..31:   MDMP header (32 bytes)
        //   32..67:  Stream directory (3 entries * 12 = 36 bytes): SystemInfo(7), Exception(6), ModuleList(4)
        //   68..123: SystemInfo (56 bytes)
        //   124..291: Exception stream (168 bytes)
        //   292..403: ModuleList (4 + 108 = 112 bytes)
        //   404..:   ModuleName MINIDUMP_STRING (4 + utf16 bytes)
        //   ..:      CodeView RSDS record (4 + 16 + 4 + utf8 bytes + 1)
        const int dirOffset = 32;
        const int sysInfoOffset = 68;
        const int excOffset = 124;
        const int modListOffset = 292;
        const int nameOffset = 404;

        var nameBytes = Encoding.Unicode.GetBytes(moduleName);
        var rsdsOffset = nameOffset + 4 + nameBytes.Length;
        var pdbBytes = Encoding.UTF8.GetBytes(pdbPath + "\0");
        var rsdsSize = 24 + pdbBytes.Length;
        var total = rsdsOffset + rsdsSize;

        var data = new byte[total];
        var span = data.AsSpan();

        // Header
        BinaryPrimitives.WriteUInt32LittleEndian(span[0..], 0x504D444D); // MDMP
        BinaryPrimitives.WriteUInt32LittleEndian(span[8..], 3);          // 3 streams
        BinaryPrimitives.WriteUInt32LittleEndian(span[12..], dirOffset);

        // Stream 0: SystemInfo (7)
        BinaryPrimitives.WriteUInt32LittleEndian(span[(dirOffset + 0)..], 7);
        BinaryPrimitives.WriteUInt32LittleEndian(span[(dirOffset + 4)..], 56);
        BinaryPrimitives.WriteUInt32LittleEndian(span[(dirOffset + 8)..], sysInfoOffset);
        BinaryPrimitives.WriteUInt16LittleEndian(span[sysInfoOffset..], 9); // x64
        BinaryPrimitives.WriteUInt32LittleEndian(span[(sysInfoOffset + 8)..], 10);
        BinaryPrimitives.WriteUInt32LittleEndian(span[(sysInfoOffset + 12)..], 0);
        BinaryPrimitives.WriteUInt32LittleEndian(span[(sysInfoOffset + 16)..], 26100);
        BinaryPrimitives.WriteUInt32LittleEndian(span[(sysInfoOffset + 20)..], 2);

        // Stream 1: Exception (6)
        BinaryPrimitives.WriteUInt32LittleEndian(span[(dirOffset + 12)..], 6);
        BinaryPrimitives.WriteUInt32LittleEndian(span[(dirOffset + 16)..], 168);
        BinaryPrimitives.WriteUInt32LittleEndian(span[(dirOffset + 20)..], excOffset);
        BinaryPrimitives.WriteUInt32LittleEndian(span[excOffset..], 100); // ThreadId
        BinaryPrimitives.WriteUInt32LittleEndian(span[(excOffset + 8)..], 0xC0000005);
        BinaryPrimitives.WriteUInt64LittleEndian(span[(excOffset + 8 + 16)..], 0x00007FF7_00001234UL); // Inside module!

        // Stream 2: ModuleList (4)
        BinaryPrimitives.WriteUInt32LittleEndian(span[(dirOffset + 24)..], 4);
        BinaryPrimitives.WriteUInt32LittleEndian(span[(dirOffset + 28)..], 112);
        BinaryPrimitives.WriteUInt32LittleEndian(span[(dirOffset + 32)..], modListOffset);
        BinaryPrimitives.WriteUInt32LittleEndian(span[modListOffset..], 1); // 1 module

        var m = modListOffset + 4;
        BinaryPrimitives.WriteUInt64LittleEndian(span[m..], 0x00007FF7_00000000UL); // BaseAddress
        BinaryPrimitives.WriteUInt32LittleEndian(span[(m + 8)..], 0x00010000);      // ImageSize
        BinaryPrimitives.WriteUInt32LittleEndian(span[(m + 16)..], 1700000000);     // TimeDateStamp
        BinaryPrimitives.WriteUInt32LittleEndian(span[(m + 20)..], (uint)nameOffset);
        // VS_FIXEDFILEINFO at +24: version 2.4.19.8
        BinaryPrimitives.WriteUInt32LittleEndian(span[(m + 24)..], 0xFEEF04BD);
        BinaryPrimitives.WriteUInt32LittleEndian(span[(m + 32)..], (2u << 16) | 4u);
        BinaryPrimitives.WriteUInt32LittleEndian(span[(m + 36)..], (19u << 16) | 8u);
        // CvRecord at +76 (DataSize) and +80 (Rva)
        BinaryPrimitives.WriteUInt32LittleEndian(span[(m + 76)..], (uint)rsdsSize);
        BinaryPrimitives.WriteUInt32LittleEndian(span[(m + 80)..], (uint)rsdsOffset);

        // Module name string
        BinaryPrimitives.WriteUInt32LittleEndian(span[nameOffset..], (uint)nameBytes.Length);
        nameBytes.CopyTo(span[(nameOffset + 4)..]);

        // CodeView RSDS record
        BinaryPrimitives.WriteUInt32LittleEndian(span[rsdsOffset..], 0x53445352); // "RSDS"
        pdbGuid.TryWriteBytes(span[(rsdsOffset + 4)..(rsdsOffset + 20)]);
        BinaryPrimitives.WriteUInt32LittleEndian(span[(rsdsOffset + 20)..], pdbAge);
        pdbBytes.CopyTo(span[(rsdsOffset + 24)..]);

        return data;
    }
}
