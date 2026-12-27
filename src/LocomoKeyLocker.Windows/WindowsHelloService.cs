using Windows.Security.Credentials.UI;

namespace LocomoKeyLocker.Windows;

/// <summary>
/// Thin wrapper around Windows Hello (UserConsentVerifier) for PIN/biometric unlock & critical HITL confirmation.
/// </summary>
public static class WindowsHelloService
{
    public static async Task<bool> IsAvailableAsync()
    {
        try
        {
            var availability = await UserConsentVerifier.CheckAvailabilityAsync();
            return availability == UserConsentVerifierAvailability.Available;
        }
        catch
        {
            return false;
        }
    }

    public static async Task<bool> RequestVerificationAsync(string promptMessage)
    {
        if (!await IsAvailableAsync().ConfigureAwait(false))
            return false;

        var result = await UserConsentVerifier.RequestVerificationAsync(promptMessage);
        return result == UserConsentVerificationResult.Verified;
    }
}
