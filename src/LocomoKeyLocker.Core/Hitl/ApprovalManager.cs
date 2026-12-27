namespace LocomoKeyLocker.Core.Hitl;

public enum ApprovalDecision
{
    Pending,
    ApprovedOnce,
    Denied,
    Expired,
    Revoked
}

public sealed record ApprovalRequest(
    string ApprovalId,
    string ActionType,
    string ActorAgent,
    string TargetHandle,
    string CommandPreview,
    string? ScriptSha256,
    DateTimeOffset ExpiresAtUtc,
    string RiskLevel = "CRITICAL_PROD");

public sealed record ApprovalResult(
    string ApprovalId,
    ApprovalDecision Decision,
    Dictionary<string, string>? UserInputs = null);

/// <summary>
/// Thread-safe ephemeral HITL approval coordinator (max_uses=1, TTL expiry, RevokeAll for Panic Lock).
/// </summary>
public sealed class ApprovalManager
{
    private readonly object _lock = new();
    private readonly Dictionary<string, (ApprovalRequest Request, TaskCompletionSource<ApprovalResult> Tcs)> _pending = [];
    private readonly Action<ApprovalRequest>? _onRequestCreated;

    public ApprovalManager(Action<ApprovalRequest>? onRequestCreated = null)
    {
        _onRequestCreated = onRequestCreated;
    }

    public int PendingCount
    {
        get { lock (_lock) return _pending.Count; }
    }

    public async Task<ApprovalResult> RequestApprovalAsync(
        string actionType,
        string actorAgent,
        string targetHandle,
        string commandPreview,
        string? scriptSha256 = null,
        TimeSpan? ttl = null,
        string riskLevel = "CRITICAL_PROD",
        CancellationToken ct = default)
    {
        var timeout = ttl ?? TimeSpan.FromSeconds(90);
        string id = Guid.NewGuid().ToString("D");
        var req = new ApprovalRequest(
            ApprovalId: id,
            ActionType: actionType,
            ActorAgent: actorAgent,
            TargetHandle: targetHandle,
            CommandPreview: commandPreview,
            ScriptSha256: scriptSha256,
            ExpiresAtUtc: DateTimeOffset.UtcNow.Add(timeout),
            RiskLevel: riskLevel);

        var tcs = new TaskCompletionSource<ApprovalResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        lock (_lock)
        {
            _pending[id] = (req, tcs);
        }

        _onRequestCreated?.Invoke(req);

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(timeout);

        try
        {
            using var reg = timeoutCts.Token.Register(() =>
            {
                ResolveInternal(id, ApprovalDecision.Expired, null);
            });
            return await tcs.Task.ConfigureAwait(false);
        }
        finally
        {
            lock (_lock)
            {
                _pending.Remove(id);
            }
        }
    }

    public bool Decide(string approvalId, ApprovalDecision decision, Dictionary<string, string>? userInputs = null)
    {
        if (decision is not (ApprovalDecision.ApprovedOnce or ApprovalDecision.Denied))
            return false;
        return ResolveInternal(approvalId, decision, userInputs);
    }

    public int RevokeAll()
    {
        List<(string Id, TaskCompletionSource<ApprovalResult> Tcs)> snapshot;
        lock (_lock)
        {
            snapshot = _pending.Select(kv => (kv.Key, kv.Value.Tcs)).ToList();
            _pending.Clear();
        }
        foreach (var (id, tcs) in snapshot)
        {
            tcs.TrySetResult(new ApprovalResult(id, ApprovalDecision.Revoked));
        }
        return snapshot.Count;
    }

    private bool ResolveInternal(string approvalId, ApprovalDecision decision, Dictionary<string, string>? userInputs)
    {
        TaskCompletionSource<ApprovalResult>? tcs = null;
        lock (_lock)
        {
            if (!_pending.TryGetValue(approvalId, out var entry))
                return false;
            tcs = entry.Tcs;
            _pending.Remove(approvalId); // Single-use burn (max_uses=1)
        }
        return tcs.TrySetResult(new ApprovalResult(approvalId, decision, userInputs));
    }
}
