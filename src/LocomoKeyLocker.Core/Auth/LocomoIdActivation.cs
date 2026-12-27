namespace LocomoKeyLocker.Core.Auth;

public sealed record ActivationResult(bool Ok, string Message, string? ActivationToken = null, string? AccountEmail = null);

/// <summary>
/// Contract for mandatory one-time online activation with locomo.id (both Register & existing-user Login).
/// Keeps locomo.id credentials strictly separated from Local Master Passphrase.
/// </summary>
public interface ILocomoIdActivationClient
{
    Task<ActivationResult> RegisterAndActivateAsync(
        string fullName,
        string email,
        string locomoPassword,
        CancellationToken ct = default);

    Task<ActivationResult> LoginAndActivateAsync(
        string email,
        string locomoPassword,
        CancellationToken ct = default);
}

/// <summary>
/// Ready-to-wire local contract stub used until the final live locomo.id auth endpoints are connected.
/// Never stores or logs passwords; issues opaque local activation receipts for DPAPI persistence.
/// </summary>
public sealed class LocalStubActivationClient : ILocomoIdActivationClient
{
    public Task<ActivationResult> RegisterAndActivateAsync(
        string fullName,
        string email,
        string locomoPassword,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(fullName) || string.IsNullOrWhiteSpace(email) || string.IsNullOrWhiteSpace(locomoPassword))
            return Task.FromResult(new ActivationResult(false, "Nama, email, dan password locomo.id wajib diisi."));

        if (!email.Contains('@', StringComparison.Ordinal))
            return Task.FromResult(new ActivationResult(false, "Format email locomo.id tidak valid."));

        string opaqueToken = $"lkl_act_reg_{Guid.NewGuid():N}";
        return Task.FromResult(new ActivationResult(true, "Pendaftaran & aktivasi berhasil (token disimpan via DPAPI).", opaqueToken, email.Trim()));
    }

    public Task<ActivationResult> LoginAndActivateAsync(
        string email,
        string locomoPassword,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(email) || string.IsNullOrWhiteSpace(locomoPassword))
            return Task.FromResult(new ActivationResult(false, "Email dan password locomo.id wajib diisi."));

        if (!email.Contains('@', StringComparison.Ordinal))
            return Task.FromResult(new ActivationResult(false, "Format email locomo.id tidak valid."));

        string opaqueToken = $"lkl_act_login_{Guid.NewGuid():N}";
        return Task.FromResult(new ActivationResult(true, "Login locomo.id berhasil (token disimpan via DPAPI).", opaqueToken, email.Trim()));
    }
}
