using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Upuaut.Core.AI;

/// <summary>
/// Thread-safe, atomic multi-profile BYOK vault with per-profile DPAPI encryption,
/// per-workspace routing, fallback selection, and default outbound redaction settings.
/// Automatically migrates legacy single-profile <c>llm-assistant.json</c> files on first load.
/// </summary>
public sealed class AiProfileVaultService : IAiProfileVaultService, IAiConfigurationService
{
    private const int CurrentSchemaVersion = 3;
    private const int MinOutputTokens = 64;
    private const int MaxOutputTokensLimit = 65_536;
    private const int DefaultMaxOutputTokens = 3_000;

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        MaxDepth = 32,
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter(allowIntegerValues: true) }
    };

    private static readonly JsonSerializerOptions LegacyJsonOptions = new(JsonSerializerDefaults.Web)
    {
        MaxDepth = 32
    };

    private readonly string _vaultPath;
    private readonly string _legacyPath;
    private readonly ISecretProtector _protector;
    private readonly object _gate = new();
    private StoredVault _vault = new(CurrentSchemaVersion, null, [], new(), null, AiRedactionOptions.Default);

    public AiProfileVaultService()
        : this(
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Upuaut", "Settings", "llm-profiles.json"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Upuaut", "Settings", "llm-assistant.json"),
            new DpapiSecretStore())
    {
    }

    public AiProfileVaultService(string vaultPath, string? legacyPath, ISecretProtector protector)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(vaultPath);
        ArgumentNullException.ThrowIfNull(protector);
        _vaultPath = vaultPath;
        _legacyPath = legacyPath ?? string.Empty;
        _protector = protector;
        LoadOrMigrate();
    }

    public AiVaultSnapshot LoadVault()
    {
        lock (_gate)
        {
            var profiles = _vault.Profiles.Select(ToPublicProfile).ToArray();
            var routes = new Dictionary<AiAnalysisDomain, string>(_vault.DomainRoutes ?? new());
            return new AiVaultSnapshot(
                _vault.ActiveProfileId,
                profiles,
                routes,
                _vault.FallbackProfileId,
                _vault.Redaction ?? AiRedactionOptions.Default);
        }
    }

    public AiProfile? GetActiveProfile()
    {
        lock (_gate)
        {
            var active = FindActiveUnsafe();
            return active is null ? null : ToPublicProfile(active);
        }
    }

    public AiProfile? GetProfile(string profileId)
    {
        if (string.IsNullOrWhiteSpace(profileId)) return null;
        lock (_gate)
        {
            var match = _vault.Profiles.FirstOrDefault(p => string.Equals(p.Id, profileId, StringComparison.Ordinal));
            return match is null ? null : ToPublicProfile(match);
        }
    }

    public AiProfile? ResolveProfileForDomain(AiAnalysisDomain domain) => LoadVault().ResolveForDomain(domain);

    public AiProfile SaveProfile(AiProfileDraft draft, string? apiKey, bool setActive = true)
    {
        ArgumentNullException.ThrowIfNull(draft);
        if (!Enum.IsDefined(draft.Provider))
            throw new InvalidOperationException("Choose a supported AI provider.");

        var endpoint = AiProviderCatalog.ValidateEndpoint(draft.Provider, draft.EndpointUrl);
        var model = ValidateShortValue(draft.Model, "Model ID", 128);
        var descriptor = AiProviderCatalog.Get(draft.Provider);
        var name = string.IsNullOrWhiteSpace(draft.Name)
            ? $"{descriptor.DisplayName} · {model}"
            : ValidateShortValue(draft.Name, "Profile name", 80);

        if (!string.IsNullOrWhiteSpace(apiKey) && (apiKey.Length > 4096 || apiKey.Any(char.IsControl)))
            throw new InvalidOperationException("The API key has an invalid length or contains control characters.");

        var maxOutputTokens = Math.Clamp(draft.MaxOutputTokens <= 0 ? DefaultMaxOutputTokens : draft.MaxOutputTokens, MinOutputTokens, MaxOutputTokensLimit);
        var temperature = Math.Clamp(double.IsFinite(draft.Temperature) ? draft.Temperature : 0.2, 0.0, 2.0);
        int? contextWindowHint = draft.ContextWindowHint is > 0 ? Math.Min(draft.ContextWindowHint.Value, 10_000_000) : null;
        var requiresKey = AiProviderCatalog.RequiresApiKey(draft.Provider, endpoint);

        lock (_gate)
        {
            var id = string.IsNullOrWhiteSpace(draft.Id) ? Guid.NewGuid().ToString("N")[..12] : draft.Id.Trim();
            var existingIndex = _vault.Profiles.FindIndex(p => string.Equals(p.Id, id, StringComparison.Ordinal));
            var existing = existingIndex >= 0 ? _vault.Profiles[existingIndex] : null;

            string? protectedKey = !string.IsNullOrWhiteSpace(apiKey)
                ? _protector.Protect(apiKey.Trim())
                : existing?.ProtectedApiKey;

            if (requiresKey && string.IsNullOrWhiteSpace(protectedKey))
                throw new InvalidOperationException($"Enter an API key for {descriptor.DisplayName} before saving this profile.");

            var stored = new StoredProfile(
                id,
                name,
                draft.Provider,
                endpoint,
                model,
                protectedKey,
                maxOutputTokens,
                temperature,
                contextWindowHint);

            var updated = new List<StoredProfile>(_vault.Profiles);
            if (existingIndex >= 0)
                updated[existingIndex] = stored;
            else
                updated.Add(stored);

            var activeId = setActive || string.IsNullOrWhiteSpace(_vault.ActiveProfileId)
                ? stored.Id
                : _vault.ActiveProfileId;

            _vault = _vault with
            {
                SchemaVersion = CurrentSchemaVersion,
                ActiveProfileId = activeId,
                Profiles = updated
            };
            Persist();
            return ToPublicProfile(stored);
        }
    }

    public void SetActiveProfile(string profileId)
    {
        if (string.IsNullOrWhiteSpace(profileId))
            throw new InvalidOperationException("Select a valid AI profile.");

        lock (_gate)
        {
            var exists = _vault.Profiles.Any(p => string.Equals(p.Id, profileId, StringComparison.Ordinal));
            if (!exists)
                throw new InvalidOperationException("The selected AI profile no longer exists.");

            _vault = _vault with { ActiveProfileId = profileId };
            Persist();
        }
    }

    public void DeleteProfile(string profileId)
    {
        if (string.IsNullOrWhiteSpace(profileId)) return;

        lock (_gate)
        {
            var updated = _vault.Profiles.Where(p => !string.Equals(p.Id, profileId, StringComparison.Ordinal)).ToList();
            if (updated.Count == _vault.Profiles.Count) return;

            var activeId = string.Equals(_vault.ActiveProfileId, profileId, StringComparison.Ordinal)
                ? updated.FirstOrDefault()?.Id
                : _vault.ActiveProfileId;

            var fallbackId = string.Equals(_vault.FallbackProfileId, profileId, StringComparison.Ordinal)
                ? null
                : _vault.FallbackProfileId;

            var routes = (_vault.DomainRoutes ?? new())
                .Where(kv => !string.Equals(kv.Value, profileId, StringComparison.Ordinal))
                .ToDictionary(kv => kv.Key, kv => kv.Value);

            _vault = _vault with
            {
                SchemaVersion = CurrentSchemaVersion,
                ActiveProfileId = activeId,
                FallbackProfileId = fallbackId,
                DomainRoutes = routes,
                Profiles = updated
            };
            Persist();
        }
    }

    public void ClearProfileApiKey(string profileId)
    {
        if (string.IsNullOrWhiteSpace(profileId)) return;

        lock (_gate)
        {
            var index = _vault.Profiles.FindIndex(p => string.Equals(p.Id, profileId, StringComparison.Ordinal));
            if (index < 0) return;

            var updated = new List<StoredProfile>(_vault.Profiles);
            updated[index] = updated[index] with { ProtectedApiKey = null };
            _vault = _vault with { Profiles = updated };
            Persist();
        }
    }

    public void SetDomainRoute(AiAnalysisDomain domain, string? profileId)
    {
        if (!Enum.IsDefined(domain))
            throw new InvalidOperationException("Unknown analysis workspace domain.");

        lock (_gate)
        {
            var routes = new Dictionary<AiAnalysisDomain, string>(_vault.DomainRoutes ?? new());
            if (string.IsNullOrWhiteSpace(profileId))
            {
                routes.Remove(domain);
            }
            else
            {
                if (!_vault.Profiles.Any(p => string.Equals(p.Id, profileId, StringComparison.Ordinal)))
                    throw new InvalidOperationException("The selected routing profile does not exist.");
                routes[domain] = profileId;
            }

            _vault = _vault with { SchemaVersion = CurrentSchemaVersion, DomainRoutes = routes };
            Persist();
        }
    }

    public void SetFallbackProfile(string? profileId)
    {
        lock (_gate)
        {
            string? normalized = null;
            if (!string.IsNullOrWhiteSpace(profileId))
            {
                if (!_vault.Profiles.Any(p => string.Equals(p.Id, profileId, StringComparison.Ordinal)))
                    throw new InvalidOperationException("The selected fallback profile does not exist.");
                normalized = profileId;
            }

            _vault = _vault with { SchemaVersion = CurrentSchemaVersion, FallbackProfileId = normalized };
            Persist();
        }
    }

    public void SetRedactionOptions(AiRedactionOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        lock (_gate)
        {
            _vault = _vault with { SchemaVersion = CurrentSchemaVersion, Redaction = options };
            Persist();
        }
    }

    public string? GetApiKeyForProfile(string profileId)
    {
        if (string.IsNullOrWhiteSpace(profileId)) return null;

        lock (_gate)
        {
            var profile = _vault.Profiles.FirstOrDefault(p => string.Equals(p.Id, profileId, StringComparison.Ordinal));
            if (profile is null || string.IsNullOrWhiteSpace(profile.ProtectedApiKey))
                return null;
            return _protector.Unprotect(profile.ProtectedApiKey);
        }
    }

    // --- IAiConfigurationService backward-compatible facade ---

    public AiConfiguration LoadConfiguration()
    {
        lock (_gate)
        {
            var active = FindActiveUnsafe();
            if (active is null)
            {
                var fallback = AiProviderCatalog.Get(AiProvider.DeepSeek);
                return new AiConfiguration(fallback.Provider, fallback.DefaultEndpointUrl, fallback.DefaultModel, false, true);
            }

            return ToPublicProfile(active).ToConfiguration();
        }
    }

    public void SaveConfiguration(AiConfiguration configuration, string? apiKey)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        var active = GetActiveProfile();
        var descriptor = AiProviderCatalog.Get(configuration.Provider);
        var draft = new AiProfileDraft(
            Id: configuration.ProfileId ?? active?.Id,
            Name: configuration.ProfileName ?? active?.Name ?? $"{descriptor.DisplayName} · {configuration.Model}",
            Provider: configuration.Provider,
            EndpointUrl: configuration.EndpointUrl,
            Model: configuration.Model,
            MaxOutputTokens: active?.MaxOutputTokens ?? DefaultMaxOutputTokens,
            Temperature: active?.Temperature ?? 0.2,
            ContextWindowHint: active?.ContextWindowHint);

        SaveProfile(draft, apiKey, setActive: true);
    }

    public void ClearApiKey()
    {
        var active = GetActiveProfile();
        if (active is not null)
            ClearProfileApiKey(active.Id);
    }

    public string GetApiKeyForRequest()
    {
        var active = GetActiveProfile();
        if (active is null)
            throw new InvalidOperationException("Configure an AI profile before requesting an AI review.");

        var key = GetApiKeyForProfile(active.Id);
        if (string.IsNullOrWhiteSpace(key))
        {
            if (active.RequiresApiKey)
                throw new InvalidOperationException($"Configure and save an API key for \"{active.Name}\" before requesting an AI review.");
            return string.Empty;
        }

        return key;
    }

    private StoredProfile? FindActiveUnsafe()
    {
        if (_vault.Profiles.Count == 0) return null;
        if (!string.IsNullOrWhiteSpace(_vault.ActiveProfileId))
        {
            var match = _vault.Profiles.FirstOrDefault(p => string.Equals(p.Id, _vault.ActiveProfileId, StringComparison.Ordinal));
            if (match is not null) return match;
        }
        return _vault.Profiles[0];
    }

    private static AiProfile ToPublicProfile(StoredProfile stored) =>
        new(
            stored.Id,
            stored.Name,
            stored.Provider,
            stored.EndpointUrl,
            stored.Model,
            !string.IsNullOrWhiteSpace(stored.ProtectedApiKey),
            AiProviderCatalog.RequiresApiKey(stored.Provider, stored.EndpointUrl),
            stored.MaxOutputTokens <= 0 ? DefaultMaxOutputTokens : stored.MaxOutputTokens,
            double.IsFinite(stored.Temperature) ? stored.Temperature : 0.2,
            stored.ContextWindowHint);

    private void LoadOrMigrate()
    {
        lock (_gate)
        {
            if (File.Exists(_vaultPath))
            {
                try
                {
                    var loaded = JsonSerializer.Deserialize<StoredVault>(File.ReadAllText(_vaultPath), JsonOptions);
                    if (loaded?.Profiles is not null)
                    {
                        var valid = loaded.Profiles
                            .Where(p => !string.IsNullOrWhiteSpace(p.Id)
                                && Enum.IsDefined(p.Provider)
                                && Uri.TryCreate(p.EndpointUrl, UriKind.Absolute, out _))
                            .ToList();

                        var validIds = valid.Select(p => p.Id).ToHashSet(StringComparer.Ordinal);
                        var activeId = validIds.Contains(loaded.ActiveProfileId ?? string.Empty)
                            ? loaded.ActiveProfileId
                            : valid.FirstOrDefault()?.Id;
                        var fallbackId = validIds.Contains(loaded.FallbackProfileId ?? string.Empty)
                            ? loaded.FallbackProfileId
                            : null;
                        var routes = (loaded.DomainRoutes ?? new())
                            .Where(kv => Enum.IsDefined(kv.Key) && validIds.Contains(kv.Value))
                            .ToDictionary(kv => kv.Key, kv => kv.Value);

                        _vault = new StoredVault(
                            CurrentSchemaVersion,
                            activeId,
                            valid,
                            routes,
                            fallbackId,
                            loaded.Redaction ?? AiRedactionOptions.Default);
                        return;
                    }
                }
                catch
                {
                    _vault = new StoredVault(CurrentSchemaVersion, null, [], new(), null, AiRedactionOptions.Default);
                    return;
                }
            }

            if (!string.IsNullOrWhiteSpace(_legacyPath) && File.Exists(_legacyPath))
            {
                TryMigrateLegacyUnsafe();
            }
        }
    }

    private void TryMigrateLegacyUnsafe()
    {
        try
        {
            var legacy = JsonSerializer.Deserialize<LegacyStoredConfiguration>(File.ReadAllText(_legacyPath), LegacyJsonOptions);
            if (legacy is null || !Enum.IsDefined(legacy.Provider) || string.IsNullOrWhiteSpace(legacy.EndpointUrl) || !Uri.TryCreate(legacy.EndpointUrl, UriKind.Absolute, out _))
                return;

            var normalizedEndpoint = AiProviderCatalog.NormalizeEndpoint(legacy.Provider, legacy.EndpointUrl);
            var descriptor = AiProviderCatalog.Get(legacy.Provider);
            var model = string.IsNullOrWhiteSpace(legacy.Model) ? descriptor.DefaultModel : legacy.Model.Trim();
            var profile = new StoredProfile(
                Id: "migrated-default",
                Name: $"{descriptor.DisplayName} (Migrated)",
                Provider: legacy.Provider,
                EndpointUrl: normalizedEndpoint,
                Model: model,
                ProtectedApiKey: legacy.ProtectedApiKey,
                MaxOutputTokens: DefaultMaxOutputTokens,
                Temperature: 0.2,
                ContextWindowHint: null);

            _vault = new StoredVault(CurrentSchemaVersion, profile.Id, [profile], new(), null, AiRedactionOptions.Default);
            Persist();
        }
        catch
        {
            // Keep clean empty vault if legacy file is unreadable.
        }
    }

    private void Persist()
    {
        var directory = Path.GetDirectoryName(_vaultPath);
        if (!string.IsNullOrWhiteSpace(directory))
            Directory.CreateDirectory(directory);

        var tempPath = _vaultPath + ".tmp";
        File.WriteAllText(tempPath, JsonSerializer.Serialize(_vault, JsonOptions), new UTF8Encoding(false));
        File.Move(tempPath, _vaultPath, overwrite: true);
    }

    private static string ValidateShortValue(string? value, string label, int maximum)
    {
        var normalized = value?.Trim() ?? string.Empty;
        if (normalized.Length is 0 || normalized.Length > maximum || normalized.Any(char.IsControl))
            throw new InvalidOperationException($"Enter a valid {label.ToLowerInvariant()} (up to {maximum} characters).");
        return normalized;
    }

    private sealed record StoredVault(
        int SchemaVersion,
        string? ActiveProfileId,
        List<StoredProfile> Profiles,
        Dictionary<AiAnalysisDomain, string>? DomainRoutes,
        string? FallbackProfileId,
        AiRedactionOptions? Redaction);

    private sealed record StoredProfile(
        string Id,
        string Name,
        AiProvider Provider,
        string EndpointUrl,
        string Model,
        string? ProtectedApiKey,
        int MaxOutputTokens,
        double Temperature,
        int? ContextWindowHint);

    private sealed record LegacyStoredConfiguration(
        AiProvider Provider,
        string EndpointUrl,
        string Model,
        string? ProtectedApiKey);
}
