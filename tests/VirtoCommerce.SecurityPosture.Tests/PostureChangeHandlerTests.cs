using System;
using System.Collections.Generic;
using VirtoCommerce.Platform.Core.Common;
using VirtoCommerce.Platform.Core.Events;
using VirtoCommerce.Platform.Core.Security;
using VirtoCommerce.SecurityPosture.Data.Jobs;
using Xunit;

namespace VirtoCommerce.SecurityPosture.Tests;

/// <summary>Every sign-in updates the user; only changes that can move a control start a re-assessment.</summary>
public class PostureChangeHandlerTests
{
    private static ApplicationUser User(Action<ApplicationUser> change = null)
    {
        var user = new ApplicationUser { Id = "u1", UserName = "elena", IsAdministrator = false, UserType = "Administrator", Roles = new List<Role> { new() { Id = "r1" } } };
        change?.Invoke(user);
        return user;
    }

    private static GenericChangedEntry<ApplicationUser> Changed(ApplicationUser after) => new(after, User(), EntryState.Modified);

    [Fact]
    public void ASignIn_IsNotSecurityRelevant()
    {
        Assert.False(PostureChangeHandler.IsSecurityRelevant(Changed(User(u => u.LastLoginDate = DateTime.UtcNow))));
    }

    [Theory]
    [InlineData("admin")]
    [InlineData("twoFactor")]
    [InlineData("role")]
    [InlineData("password")]
    public void ASecurityChange_IsRelevant(string what)
    {
        var after = User(u =>
        {
            switch (what)
            {
                case "admin": u.IsAdministrator = true; break;
                case "twoFactor": u.TwoFactorEnabled = true; break;
                case "role": u.Roles = new List<Role> { new() { Id = "r1" }, new() { Id = "r2" } }; break;
                case "password": u.PasswordHash = "new-hash"; break;
            }
        });

        Assert.True(PostureChangeHandler.IsSecurityRelevant(Changed(after)));
    }

    [Fact]
    public void ANewOrDeletedUser_IsRelevant()
    {
        Assert.True(PostureChangeHandler.IsSecurityRelevant(new GenericChangedEntry<ApplicationUser>(User(), EntryState.Added)));
        Assert.True(PostureChangeHandler.IsSecurityRelevant(new GenericChangedEntry<ApplicationUser>(User(), EntryState.Deleted)));
    }
}
