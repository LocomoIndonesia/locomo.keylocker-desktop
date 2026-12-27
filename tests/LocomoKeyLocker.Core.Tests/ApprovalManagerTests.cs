using LocomoKeyLocker.Core.Hitl;
using Xunit;

namespace LocomoKeyLocker.Core.Tests;

public class ApprovalManagerTests
{
    [Fact]
    public async Task ApproveOnce_BurnsAfterFirstDecision_AndRevokeAllWorks()
    {
        ApprovalRequest? created = null;
        var mgr = new ApprovalManager(r => created = r);

        var waitTask = mgr.RequestApprovalAsync("DEPLOY", "antigravity", "lkl://app/prod", "upload .env");
        Assert.NotNull(created);
        Assert.Equal(1, mgr.PendingCount);

        Assert.True(mgr.Decide(created!.ApprovalId, ApprovalDecision.ApprovedOnce));
        Assert.False(mgr.Decide(created.ApprovalId, ApprovalDecision.Denied)); // already burned!
        var res = await waitTask;
        Assert.Equal(ApprovalDecision.ApprovedOnce, res.Decision);
        Assert.Equal(0, mgr.PendingCount);

        var pending2 = mgr.RequestApprovalAsync("SSH", "cursor", "lkl://app/vps", "restart nginx");
        Assert.Equal(1, mgr.RevokeAll());
        var revoked = await pending2;
        Assert.Equal(ApprovalDecision.Revoked, revoked.Decision);
    }
}
