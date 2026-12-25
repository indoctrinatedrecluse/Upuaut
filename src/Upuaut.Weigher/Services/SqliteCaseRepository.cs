using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Upuaut.Core.Models;

namespace Upuaut.Weigher.Services;

/// <summary>Lightweight summary row returned when browsing or searching saved SQLite cases.</summary>
public sealed record SavedCaseSummary(
    long Id,
    string CaseTitle,
    DateTimeOffset SavedAt,
    string Channel,
    int ItemCount,
    int ReviewedPackets,
    int NoteCount);

/// <summary>Persistent investigation archive backed by SQLite with FTS5 full-text search.</summary>
public interface ICaseRepository
{
    string DatabasePath { get; }
    long SaveCase(TriageCase triageCase);
    IReadOnlyList<SavedCaseSummary> ListCases(string? searchQuery = null, int limit = 50);
    TriageCase? LoadCase(long id);
    void DeleteCase(long id);
}

/// <summary>
/// Thread-safe SQLite + FTS5 repository for persisting <see cref="TriageCase"/> snapshots
/// across sessions with instant full-text search across titles, providers, event messages, and notes.
/// </summary>
public sealed class SqliteCaseRepository : ICaseRepository
{
    private const int MaxIndexedTextLength = 250_000;

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        MaxDepth = 32
    };

    private readonly string _dbPath;
    private readonly string _connectionString;
    private readonly object _initGate = new();
    private bool _initialized;

    public string DatabasePath => _dbPath;

    public SqliteCaseRepository()
        : this(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Upuaut", "Data", "cases.db"))
    {
    }

    public SqliteCaseRepository(string databasePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(databasePath);
        _dbPath = Path.GetFullPath(databasePath);
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = _dbPath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Shared
        }.ToString();
    }

    public long SaveCase(TriageCase triageCase)
    {
        ArgumentNullException.ThrowIfNull(triageCase);
        EnsureInitialized();

        var json = JsonSerializer.Serialize(triageCase, JsonOptions);
        var notesText = BuildNotesIndexText(triageCase);
        var eventsText = BuildEventsIndexText(triageCase);

        using var conn = OpenConnection();
        using var tx = conn.BeginTransaction();

        long id;
        using (var insert = conn.CreateCommand())
        {
            insert.Transaction = tx;
            insert.CommandText = """
                INSERT INTO cases (title, saved_at_utc, channel, item_count, reviewed_packets, note_count, payload_json)
                VALUES ($title, $savedAt, $channel, $itemCount, $reviewedPackets, $noteCount, $payload);
                SELECT last_insert_rowid();
                """;
            insert.Parameters.AddWithValue("$title", triageCase.CaseTitle ?? "Untitled investigation");
            insert.Parameters.AddWithValue("$savedAt", triageCase.SavedAt.ToUniversalTime().ToString("O"));
            insert.Parameters.AddWithValue("$channel", triageCase.Channel ?? "Both");
            insert.Parameters.AddWithValue("$itemCount", triageCase.Items.Count);
            insert.Parameters.AddWithValue("$reviewedPackets", triageCase.ReviewedPackets);
            insert.Parameters.AddWithValue("$noteCount", triageCase.Notes.Count(kv => !string.IsNullOrWhiteSpace(kv.Value)));
            insert.Parameters.AddWithValue("$payload", json);
            id = (long)insert.ExecuteScalar()!;
        }

        using (var fts = conn.CreateCommand())
        {
            fts.Transaction = tx;
            fts.CommandText = """
                INSERT INTO cases_fts (rowid, title, channel, notes_text, events_text)
                VALUES ($id, $title, $channel, $notes, $events);
                """;
            fts.Parameters.AddWithValue("$id", id);
            fts.Parameters.AddWithValue("$title", triageCase.CaseTitle ?? string.Empty);
            fts.Parameters.AddWithValue("$channel", triageCase.Channel ?? string.Empty);
            fts.Parameters.AddWithValue("$notes", notesText);
            fts.Parameters.AddWithValue("$events", eventsText);
            fts.ExecuteNonQuery();
        }

        tx.Commit();
        return id;
    }

    public IReadOnlyList<SavedCaseSummary> ListCases(string? searchQuery = null, int limit = 50)
    {
        EnsureInitialized();
        var capped = Math.Clamp(limit, 1, 500);
        var ftsQuery = BuildSafeFtsQuery(searchQuery);

        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();

        if (ftsQuery is null)
        {
            cmd.CommandText = """
                SELECT id, title, saved_at_utc, channel, item_count, reviewed_packets, note_count
                FROM cases
                ORDER BY saved_at_utc DESC, id DESC
                LIMIT $limit;
                """;
        }
        else
        {
            cmd.CommandText = """
                SELECT c.id, c.title, c.saved_at_utc, c.channel, c.item_count, c.reviewed_packets, c.note_count
                FROM cases_fts f
                INNER JOIN cases c ON c.id = f.rowid
                WHERE cases_fts MATCH $query
                ORDER BY bm25(cases_fts), c.saved_at_utc DESC
                LIMIT $limit;
                """;
            cmd.Parameters.AddWithValue("$query", ftsQuery);
        }

        cmd.Parameters.AddWithValue("$limit", capped);

        var results = new List<SavedCaseSummary>();
        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            var savedAtRaw = reader.GetString(2);
            var savedAt = DateTimeOffset.TryParse(savedAtRaw, out var parsed) ? parsed : DateTimeOffset.UtcNow;
            results.Add(new SavedCaseSummary(
                Id: reader.GetInt64(0),
                CaseTitle: reader.GetString(1),
                SavedAt: savedAt,
                Channel: reader.GetString(3),
                ItemCount: reader.GetInt32(4),
                ReviewedPackets: reader.GetInt32(5),
                NoteCount: reader.GetInt32(6)));
        }

        return results;
    }

    public TriageCase? LoadCase(long id)
    {
        EnsureInitialized();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT payload_json FROM cases WHERE id = $id LIMIT 1;";
        cmd.Parameters.AddWithValue("$id", id);
        var payload = cmd.ExecuteScalar() as string;
        if (string.IsNullOrWhiteSpace(payload)) return null;
        return JsonSerializer.Deserialize<TriageCase>(payload, JsonOptions);
    }

    public void DeleteCase(long id)
    {
        EnsureInitialized();
        using var conn = OpenConnection();
        using var tx = conn.BeginTransaction();

        using (var delFts = conn.CreateCommand())
        {
            delFts.Transaction = tx;
            delFts.CommandText = "DELETE FROM cases_fts WHERE rowid = $id;";
            delFts.Parameters.AddWithValue("$id", id);
            delFts.ExecuteNonQuery();
        }

        using (var delCase = conn.CreateCommand())
        {
            delCase.Transaction = tx;
            delCase.CommandText = "DELETE FROM cases WHERE id = $id;";
            delCase.Parameters.AddWithValue("$id", id);
            delCase.ExecuteNonQuery();
        }

        tx.Commit();
    }

    /// <summary>
    /// Converts user input into a safe FTS5 prefix query, stripping operators and quotes
    /// so arbitrary punctuation can never break SQLite MATCH syntax.
    /// </summary>
    internal static string? BuildSafeFtsQuery(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var tokens = new List<string>();
        var current = new StringBuilder();

        foreach (var ch in raw)
        {
            if (char.IsLetterOrDigit(ch) || ch is '_' or '.' or '-')
            {
                current.Append(ch);
            }
            else if (current.Length > 0)
            {
                tokens.Add(current.ToString());
                current.Clear();
            }
        }
        if (current.Length > 0) tokens.Add(current.ToString());
        if (tokens.Count == 0) return null;

        return string.Join(" AND ", tokens.Take(12).Select(t => $"\"{t}\"*"));
    }

    private void EnsureInitialized()
    {
        if (_initialized) return;
        lock (_initGate)
        {
            if (_initialized) return;
            var dir = Path.GetDirectoryName(_dbPath);
            if (!string.IsNullOrWhiteSpace(dir))
                Directory.CreateDirectory(dir);

            using var conn = OpenConnection();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                PRAGMA journal_mode = WAL;
                CREATE TABLE IF NOT EXISTS cases (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    title TEXT NOT NULL,
                    saved_at_utc TEXT NOT NULL,
                    channel TEXT NOT NULL,
                    item_count INTEGER NOT NULL,
                    reviewed_packets INTEGER NOT NULL,
                    note_count INTEGER NOT NULL,
                    payload_json TEXT NOT NULL
                );
                CREATE VIRTUAL TABLE IF NOT EXISTS cases_fts USING fts5(
                    title,
                    channel,
                    notes_text,
                    events_text
                );
                """;
            cmd.ExecuteNonQuery();
            _initialized = true;
        }
    }

    private SqliteConnection OpenConnection()
    {
        var conn = new SqliteConnection(_connectionString);
        conn.Open();
        return conn;
    }

    private static string BuildNotesIndexText(TriageCase triageCase)
    {
        var sb = new StringBuilder();
        foreach (var note in triageCase.Notes.Values)
        {
            if (string.IsNullOrWhiteSpace(note)) continue;
            if (sb.Length + note.Length > MaxIndexedTextLength) break;
            sb.AppendLine(note);
        }
        return sb.ToString();
    }

    private static string BuildEventsIndexText(TriageCase triageCase)
    {
        var sb = new StringBuilder();
        foreach (var item in triageCase.Items)
        {
            var line = $"{item.Log.EventId} {item.Log.ProviderName} {item.Log.SourceFile} {item.Log.Message}";
            if (sb.Length + line.Length > MaxIndexedTextLength) break;
            sb.AppendLine(line);
        }
        return sb.ToString();
    }
}
